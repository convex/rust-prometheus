// Copyright 2019 TiKV Project Authors. Licensed under Apache-2.0.

use std::borrow::Cow;
use std::io::{self, Write};

use crate::errors::Result;
use crate::histogram::BUCKET_LABEL;
use crate::proto::{self, MetricFamily, MetricType};
#[cfg(feature = "protobuf")]
use crate::proto_ext::MessageFieldExt;

use super::{check_metric_family, Encoder};

/// The OpenMetrics 1.0.0 text exposition format.
pub const OPENMETRICS_FORMAT: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

/// Default cumulative `le` bucket boundaries used when encoding [`crate::VMHistogram`]
/// metrics into OpenMetrics 1.0.0 format. Fixed boundaries ensure `sum by (le)`
/// across multiple scrape targets remains monotonic.
pub const DEFAULT_OPENMETRICS_BUCKETS: &[f64] = &[
    0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 25.0, 60.0, 120.0,
    300.0,
];

const POSITIVE_INF: &str = "+Inf";
const QUANTILE: &str = "quantile";

/// An implementation of [`Encoder`] that converts [`MetricFamily`] proto messages
/// into OpenMetrics 1.0.0 text format, including histogram exemplars and fixed
/// cumulative `le` buckets for [`crate::VMHistogram`].
#[derive(Debug, Clone)]
pub struct OpenMetricsEncoder {
    buckets: Vec<f64>,
}

impl Default for OpenMetricsEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenMetricsEncoder {
    /// Create a new OpenMetrics 1.0.0 encoder with [`DEFAULT_OPENMETRICS_BUCKETS`].
    pub fn new() -> Self {
        Self {
            buckets: DEFAULT_OPENMETRICS_BUCKETS.to_vec(),
        }
    }

    /// Create a new OpenMetrics 1.0.0 encoder with custom sorted finite `le`
    /// bucket upper bounds for [`crate::VMHistogram`] conversion.
    pub fn with_buckets(mut buckets: Vec<f64>) -> Self {
        buckets.retain(|b| b.is_finite() && *b >= 0.0);
        buckets.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        buckets.dedup();
        Self { buckets }
    }

    /// Appends OpenMetrics 1.0.0 text to a given `String` buffer.
    pub fn encode_utf8(&self, metric_families: &[MetricFamily], buf: &mut String) -> Result<()> {
        self.encode_impl(metric_families, &mut StringBuf(buf))?;
        Ok(())
    }

    /// Converts metrics to an OpenMetrics 1.0.0 `String`.
    pub fn encode_to_string(&self, metric_families: &[MetricFamily]) -> Result<String> {
        let mut buf = String::new();
        self.encode_utf8(metric_families, &mut buf)?;
        Ok(buf)
    }

    fn encode_impl(
        &self,
        metric_families: &[MetricFamily],
        writer: &mut dyn WriteUtf8,
    ) -> Result<()> {
        for mf in metric_families {
            check_metric_family(mf)?;

            let raw_name = mf.name();
            let metric_type = mf.get_field_type();
            // OpenMetrics 1.0.0 requires counter family names in # HELP / # TYPE
            // to omit the `_total` suffix while sample lines carry `_total`.
            let family_name = match metric_type {
                MetricType::COUNTER => raw_name.strip_suffix("_total").unwrap_or(raw_name),
                _ => raw_name,
            };

            let help = mf.help();
            if !help.is_empty() {
                writer.write_all("# HELP ")?;
                writer.write_all(family_name)?;
                writer.write_all(" ")?;
                writer.write_all(&escape_string(help, false))?;
                writer.write_all("\n")?;
            }

            let om_type = match metric_type {
                MetricType::COUNTER => "counter",
                MetricType::GAUGE => "gauge",
                MetricType::HISTOGRAM | MetricType::VMHISTOGRAM => "histogram",
                MetricType::SUMMARY => "summary",
                MetricType::UNTYPED => "unknown",
            };
            writer.write_all("# TYPE ")?;
            writer.write_all(family_name)?;
            writer.write_all(" ")?;
            writer.write_all(om_type)?;
            writer.write_all("\n")?;

            for m in mf.get_metric() {
                match metric_type {
                    MetricType::COUNTER => {
                        write_sample(
                            writer,
                            family_name,
                            Some("_total"),
                            m,
                            None,
                            m.get_counter().get_value(),
                            None,
                        )?;
                    }
                    MetricType::GAUGE => {
                        write_sample(
                            writer,
                            family_name,
                            None,
                            m,
                            None,
                            m.get_gauge().get_value(),
                            None,
                        )?;
                    }
                    MetricType::VMHISTOGRAM => {
                        let h = m.get_vm_histogram();
                        let num_finite = self.buckets.len();
                        let mut bucket_counts = vec![0u64; num_finite + 1];
                        let mut bucket_exemplars: Vec<Option<&proto::Exemplar>> =
                            vec![None; num_finite + 1];

                        for range in &h.ranges {
                            let ub = range.upper_bound();
                            let slot = self.buckets.partition_point(|b| *b < ub).min(num_finite);
                            bucket_counts[slot] += range.count();
                            if let Some(ex) = range.exemplar.as_ref() {
                                let replace = match bucket_exemplars[slot] {
                                    None => true,
                                    Some(prev) => ex.timestamp_s() >= prev.timestamp_s(),
                                };
                                if replace {
                                    bucket_exemplars[slot] = Some(ex);
                                }
                            }
                        }

                        let mut cumulative: u64 = 0;
                        for (i, bound) in self.buckets.iter().enumerate() {
                            cumulative += bucket_counts[i];
                            let bound_str = bound.to_string();
                            write_sample(
                                writer,
                                family_name,
                                Some("_bucket"),
                                m,
                                Some((BUCKET_LABEL, &bound_str)),
                                cumulative as f64,
                                bucket_exemplars[i],
                            )?;
                        }
                        cumulative += bucket_counts[num_finite];
                        write_sample(
                            writer,
                            family_name,
                            Some("_bucket"),
                            m,
                            Some((BUCKET_LABEL, POSITIVE_INF)),
                            cumulative as f64,
                            bucket_exemplars[num_finite],
                        )?;
                        write_sample(
                            writer,
                            family_name,
                            Some("_sum"),
                            m,
                            None,
                            h.sample_sum(),
                            None,
                        )?;
                        write_sample(
                            writer,
                            family_name,
                            Some("_count"),
                            m,
                            None,
                            h.sample_count() as f64,
                            None,
                        )?;
                    }
                    MetricType::HISTOGRAM => {
                        let h = m.get_histogram();
                        let mut inf_seen = false;
                        for b in h.get_bucket() {
                            let upper_bound = b.upper_bound();
                            let bound_str =
                                if upper_bound.is_sign_positive() && upper_bound.is_infinite() {
                                    inf_seen = true;
                                    POSITIVE_INF.to_owned()
                                } else {
                                    upper_bound.to_string()
                                };
                            write_sample(
                                writer,
                                family_name,
                                Some("_bucket"),
                                m,
                                Some((BUCKET_LABEL, &bound_str)),
                                b.cumulative_count() as f64,
                                None,
                            )?;
                        }
                        if !inf_seen {
                            write_sample(
                                writer,
                                family_name,
                                Some("_bucket"),
                                m,
                                Some((BUCKET_LABEL, POSITIVE_INF)),
                                h.get_sample_count() as f64,
                                None,
                            )?;
                        }
                        write_sample(
                            writer,
                            family_name,
                            Some("_sum"),
                            m,
                            None,
                            h.get_sample_sum(),
                            None,
                        )?;
                        write_sample(
                            writer,
                            family_name,
                            Some("_count"),
                            m,
                            None,
                            h.get_sample_count() as f64,
                            None,
                        )?;
                    }
                    MetricType::SUMMARY => {
                        let s = m.get_summary();
                        for q in s.get_quantile() {
                            let q_str = q.quantile().to_string();
                            write_sample(
                                writer,
                                family_name,
                                None,
                                m,
                                Some((QUANTILE, &q_str)),
                                q.value(),
                                None,
                            )?;
                        }
                        write_sample(
                            writer,
                            family_name,
                            Some("_sum"),
                            m,
                            None,
                            s.sample_sum(),
                            None,
                        )?;
                        write_sample(
                            writer,
                            family_name,
                            Some("_count"),
                            m,
                            None,
                            s.sample_count() as f64,
                            None,
                        )?;
                    }
                    MetricType::UNTYPED => {
                        unimplemented!();
                    }
                }
            }
        }

        writer.write_all("# EOF\n")?;
        Ok(())
    }
}

impl Encoder for OpenMetricsEncoder {
    fn encode<W: Write>(&self, metric_families: &[MetricFamily], writer: &mut W) -> Result<()> {
        self.encode_impl(metric_families, &mut *writer)
    }

    fn format_type(&self) -> &str {
        OPENMETRICS_FORMAT
    }
}

fn write_sample(
    writer: &mut dyn WriteUtf8,
    name: &str,
    name_postfix: Option<&str>,
    mc: &proto::Metric,
    additional_label: Option<(&str, &str)>,
    value: f64,
    exemplar: Option<&proto::Exemplar>,
) -> Result<()> {
    writer.write_all(name)?;
    if let Some(postfix) = name_postfix {
        writer.write_all(postfix)?;
    }

    label_pairs_to_text(mc.get_label(), additional_label, writer)?;

    writer.write_all(" ")?;
    write_f64(writer, value)?;

    let timestamp_ms = mc.timestamp_ms();
    if timestamp_ms != 0 {
        writer.write_all(" ")?;
        writer.write_all(&format!("{:.3}", timestamp_ms as f64 / 1000.0))?;
    }

    if let Some(ex) = exemplar {
        if !ex.label.is_empty() {
            writer.write_all(" # ")?;
            label_pairs_to_text(&ex.label, None, writer)?;
            writer.write_all(" ")?;
            write_f64(writer, ex.value())?;
            if ex.timestamp_s() > 0.0 {
                writer.write_all(" ")?;
                writer.write_all(&format!("{:.3}", ex.timestamp_s()))?;
            }
        }
    }

    writer.write_all("\n")?;
    Ok(())
}

fn write_f64(writer: &mut dyn WriteUtf8, value: f64) -> Result<()> {
    if value.is_nan() {
        writer.write_all("NaN")?;
    } else if value.is_infinite() {
        if value.is_sign_positive() {
            writer.write_all("+Inf")?;
        } else {
            writer.write_all("-Inf")?;
        }
    } else {
        writer.write_all(&value.to_string())?;
    }
    Ok(())
}

fn label_pairs_to_text(
    pairs: &[proto::LabelPair],
    additional_label: Option<(&str, &str)>,
    writer: &mut dyn WriteUtf8,
) -> Result<()> {
    if pairs.is_empty() && additional_label.is_none() {
        return Ok(());
    }

    let mut separator = "{";
    for lp in pairs {
        writer.write_all(separator)?;
        writer.write_all(lp.name())?;
        writer.write_all("=\"")?;
        writer.write_all(&escape_string(lp.value(), true))?;
        writer.write_all("\"")?;
        separator = ",";
    }

    if let Some((name, value)) = additional_label {
        writer.write_all(separator)?;
        writer.write_all(name)?;
        writer.write_all("=\"")?;
        writer.write_all(&escape_string(value, true))?;
        writer.write_all("\"")?;
    }

    writer.write_all("}")?;
    Ok(())
}

fn escape_string(v: &str, include_double_quote: bool) -> Cow<'_, str> {
    let first = if include_double_quote {
        memchr::memchr3(b'\\', b'\n', b'"', v.as_bytes())
    } else {
        memchr::memchr2(b'\\', b'\n', v.as_bytes())
    };

    if let Some(idx) = first {
        let mut escaped = String::with_capacity(v.len() * 2);
        escaped.push_str(&v[..idx]);
        for c in v[idx..].chars() {
            match c {
                '\\' | '\n' => escaped.extend(c.escape_default()),
                '"' if include_double_quote => escaped.extend(c.escape_default()),
                _ => escaped.push(c),
            }
        }
        Cow::Owned(escaped)
    } else {
        Cow::Borrowed(v)
    }
}

trait WriteUtf8 {
    fn write_all(&mut self, text: &str) -> io::Result<()>;
}

impl<W: Write> WriteUtf8 for W {
    fn write_all(&mut self, text: &str) -> io::Result<()> {
        Write::write_all(self, text.as_bytes())
    }
}

struct StringBuf<'a>(&'a mut String);

impl WriteUtf8 for StringBuf<'_> {
    fn write_all(&mut self, text: &str) -> io::Result<()> {
        self.0.push_str(text);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Collector;
    use crate::{Counter, Opts, Registry, TextEncoder, VMHistogram, VMHistogramVec};

    #[test]
    fn test_openmetrics_vmhistogram_with_exemplar() {
        let registry = Registry::new();
        let hist = VMHistogramVec::new(
            Opts::new("database_commit_seconds", "Commit latency"),
            &["status"],
        )
        .unwrap();
        registry.register(Box::new(hist.clone())).unwrap();

        hist.with_label_values(&["success"]).observe(0.004);
        hist.with_label_values(&["success"])
            .observe_with_exemplar(0.042, &[("traceID", "0123456789abcdef0123456789abcdef")]);
        hist.with_label_values(&["success"]).observe(1.5);

        let mfs = registry.gather();

        // TextEncoder remains unchanged (vmrange, no exemplars, no # EOF).
        let text = TextEncoder::new().encode_to_string(&mfs).unwrap();
        assert!(text.contains("vmrange="));
        assert!(!text.contains("traceID"));
        assert!(!text.contains("# EOF"));

        // OpenMetricsEncoder produces cumulative `le` buckets with the exemplar on le="0.05".
        let om = OpenMetricsEncoder::with_buckets(vec![0.005, 0.05, 1.0, 2.5])
            .encode_to_string(&mfs)
            .unwrap();
        assert!(om.starts_with(
            "# HELP database_commit_seconds Commit latency\n# TYPE database_commit_seconds histogram\n"
        ));
        assert!(om.contains("database_commit_seconds_bucket{status=\"success\",le=\"0.005\"} 1\n"));
        assert!(om.contains(
            "database_commit_seconds_bucket{status=\"success\",le=\"0.05\"} 2 # {traceID=\"0123456789abcdef0123456789abcdef\"} 0.042 "
        ));
        assert!(om.contains("database_commit_seconds_bucket{status=\"success\",le=\"1\"} 2\n"));
        assert!(om.contains("database_commit_seconds_bucket{status=\"success\",le=\"2.5\"} 3\n"));
        assert!(om.contains("database_commit_seconds_bucket{status=\"success\",le=\"+Inf\"} 3\n"));
        assert!(om.contains("database_commit_seconds_count{status=\"success\"} 3\n"));
        assert!(om.ends_with("# EOF\n"));
    }

    #[test]
    fn test_openmetrics_exemplar_overwrites_per_bucket_and_no_exemplar_has_no_hash() {
        let hist = VMHistogram::with_opts(Opts::new("req_seconds", "help")).unwrap();
        hist.observe(0.02);
        hist.observe_with_exemplar(0.02, &[("traceID", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]);
        hist.observe_with_exemplar(0.02, &[("traceID", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")]);
        // Empty exemplar labels should not overwrite or emit `#`.
        hist.observe_with_exemplar(0.5, &[]);

        let mfs = hist.collect();
        let om = OpenMetricsEncoder::with_buckets(vec![0.05, 1.0])
            .encode_to_string(&mfs)
            .unwrap();
        assert!(!om.contains("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
        assert!(om.contains(
            "req_seconds_bucket{le=\"0.05\"} 3 # {traceID=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"} 0.02 "
        ));
        assert!(om.contains("req_seconds_bucket{le=\"1\"} 4\n"));
    }

    #[test]
    fn test_openmetrics_counter_total_suffix() {
        let counter = Counter::with_opts(Opts::new("requests_total", "Total requests")).unwrap();
        counter.inc_by(5.0);
        let mfs = counter.collect();
        let om = OpenMetricsEncoder::new().encode_to_string(&mfs).unwrap();
        assert_eq!(
            om,
            "# HELP requests Total requests\n# TYPE requests counter\nrequests_total 5\n# EOF\n"
        );
    }
}
