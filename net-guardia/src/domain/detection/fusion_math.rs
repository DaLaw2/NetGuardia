use crate::domain::common::event::DetectionSource;

pub fn fused_confidence(per_source: &[f32]) -> f32 {
    if per_source.is_empty() {
        return 0.0;
    }
    let mut inverse: f64 = 1.0;
    for &c in per_source {
        let clamped = sanitize_confidence(c);
        inverse *= 1.0 - clamped;
    }
    (1.0 - inverse).clamp(0.0, 1.0) as f32
}

pub fn independent_confidences(samples: impl IntoIterator<Item = (DetectionSource, f32)>) -> Vec<f32> {
    let mut by_family: Vec<(DetectionSource, f32)> = Vec::new();
    for (source, confidence) in samples {
        let family = source.evidence_family();
        match by_family.iter_mut().find(|(known, _)| *known == family) {
            Some((_, best)) => *best = best.max(confidence),
            None => by_family.push((family, confidence)),
        }
    }
    by_family.into_iter().map(|(_, confidence)| confidence).collect()
}

fn sanitize_confidence(confidence: f32) -> f64 {
    let value = confidence as f64;
    if value.is_nan() { 0.0 } else { value.clamp(0.0, 1.0) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_fusion_returns_zero() {
        assert_eq!(fused_confidence(&[]), 0.0);
    }

    #[test]
    fn single_source_passes_through() {
        assert!((fused_confidence(&[0.8]) - 0.8).abs() < 1e-5);
        assert_eq!(fused_confidence(&[0.0]), 0.0);
        assert_eq!(fused_confidence(&[1.0]), 1.0);
    }

    #[test]
    fn two_sources_boost() {
        let got = fused_confidence(&[0.7, 0.9]);
        assert!((got - 0.97).abs() < 1e-5);
    }

    #[test]
    fn three_sources_monotone_in_count() {
        let two = fused_confidence(&[0.6, 0.7]);
        let three = fused_confidence(&[0.6, 0.7, 0.5]);
        assert!(three >= two);
    }

    #[test]
    fn four_sources_bounded() {
        let four = fused_confidence(&[0.9, 0.8, 0.7, 0.6]);
        assert!(four < 1.0);
        assert!(four > 0.99);
    }

    #[test]
    fn out_of_range_confidences_are_clamped() {
        assert_eq!(fused_confidence(&[-0.5, -0.1]), 0.0);
        assert_eq!(fused_confidence(&[2.0, 3.0]), 1.0);
    }

    #[test]
    fn non_finite_confidences_stay_bounded() {
        assert_eq!(fused_confidence(&[f32::NAN, 0.75]), 0.75);
        assert_eq!(fused_confidence(&[f32::INFINITY]), 1.0);
        assert_eq!(fused_confidence(&[f32::NEG_INFINITY]), 0.0);
    }

    #[test]
    fn correlation_derived_from_ml_is_not_independent_evidence() {
        let confs = independent_confidences([
            (DetectionSource::ML, 0.41),
            (DetectionSource::Correlation, 0.6),
            (DetectionSource::Beaconing, 0.7),
        ]);
        assert_eq!(confs, vec![0.6, 0.7]);
    }
}
