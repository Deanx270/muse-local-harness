use chrono::{DateTime, Datelike, Timelike, Utc, Weekday};
use serde::{Deserialize, Serialize};

use crate::config::PricingConfig;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TokenUsageBreakdown {
    pub prompt_tokens: u64,
    pub prompt_cache_hit_tokens: u64,
    pub prompt_cache_miss_tokens: u64,
    pub completion_tokens: u64,
}

impl TokenUsageBreakdown {
    pub fn from_api_usage(usage: &serde_json::Value) -> Self {
        let prompt_tokens = usage
            .get("prompt_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let completion_tokens = usage
            .get("completion_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        let cache_hit = usage
            .get("prompt_cache_hit_tokens")
            .and_then(|v| v.as_u64())
            .or_else(|| {
                usage
                    .get("prompt_tokens_details")
                    .and_then(|d| d.get("cached_tokens"))
                    .and_then(|v| v.as_u64())
            })
            .unwrap_or(0);

        let cache_miss = usage
            .get("prompt_cache_miss_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or_else(|| prompt_tokens.saturating_sub(cache_hit));

        Self {
            prompt_tokens,
            prompt_cache_hit_tokens: cache_hit,
            prompt_cache_miss_tokens: cache_miss,
            completion_tokens,
        }
    }
}

/// DeepSeek UTC weekday peak windows: Mon-Fri 01:00-04:00 UTC and 06:00-10:00 UTC.
pub fn is_deepseek_peak(now: DateTime<Utc>) -> bool {
    let is_weekday = !matches!(now.weekday(), Weekday::Sat | Weekday::Sun);
    if !is_weekday {
        return false;
    }
    let hour = now.hour();
    (1..4).contains(&hour) || (6..10).contains(&hour)
}

/// Select the pricing table for the active model (`deepseek-v4-pro` vs configured / `deepseek-flash` default).
pub fn pricing_for_model(model: &str, configured: &PricingConfig) -> PricingConfig {
    if model.eq_ignore_ascii_case("deepseek-v4-pro") {
        PricingConfig::deepseek_v4_pro()
    } else {
        configured.clone()
    }
}

pub fn compute_cost_usd(
    pricing: &PricingConfig,
    usage: &TokenUsageBreakdown,
    now: DateTime<Utc>,
) -> f64 {
    let peak = is_deepseek_peak(now);
    let (hit_rate, miss_rate, comp_rate) = if peak {
        (
            pricing.peak_cache_hit_per_m,
            pricing.peak_cache_miss_per_m,
            pricing.peak_completion_per_m,
        )
    } else {
        (
            pricing.off_peak_cache_hit_per_m,
            pricing.off_peak_cache_miss_per_m,
            pricing.off_peak_completion_per_m,
        )
    };

    (usage.prompt_cache_hit_tokens as f64 / 1_000_000.0) * hit_rate
        + (usage.prompt_cache_miss_tokens as f64 / 1_000_000.0) * miss_rate
        + (usage.completion_tokens as f64 / 1_000_000.0) * comp_rate
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn detects_peak_windows_and_computes_exact_cost() {
        // Tuesday 02:30 UTC -> peak
        let peak_dt = Utc.with_ymd_and_hms(2026, 12, 1, 2, 30, 0).unwrap();
        assert!(is_deepseek_peak(peak_dt));

        // Tuesday 05:00 UTC -> off-peak
        let off_dt = Utc.with_ymd_and_hms(2026, 12, 1, 5, 0, 0).unwrap();
        assert!(!is_deepseek_peak(off_dt));

        // Saturday 02:30 UTC -> weekend off-peak
        let sat_dt = Utc.with_ymd_and_hms(2026, 12, 5, 2, 30, 0).unwrap();
        assert!(!is_deepseek_peak(sat_dt));

        let pricing = PricingConfig::default();
        let usage = TokenUsageBreakdown {
            prompt_tokens: 1_000_000,
            prompt_cache_hit_tokens: 500_000,
            prompt_cache_miss_tokens: 500_000,
            completion_tokens: 100_000,
        };
        let off_cost = compute_cost_usd(&pricing, &usage, off_dt);
        let peak_cost = compute_cost_usd(&pricing, &usage, peak_dt);
        assert!((peak_cost - off_cost * 2.0).abs() < 1e-9);
        // deepseek-flash off-peak: 0.5*0.003 + 0.5*0.15 + 0.1*0.60 = 0.0015 + 0.075 + 0.06 = 0.1365
        assert!((off_cost - 0.1365).abs() < 1e-9);

        let pro_pricing = pricing_for_model("deepseek-v4-pro", &pricing);
        let pro_off = compute_cost_usd(&pro_pricing, &usage, off_dt);
        let pro_peak = compute_cost_usd(&pro_pricing, &usage, peak_dt);
        // deepseek-v4-pro off-peak: 0.5*0.022 + 0.5*0.66 + 0.1*1.98 = 0.011 + 0.33 + 0.198 = 0.539
        assert!((pro_off - 0.539).abs() < 1e-9);
        assert!((pro_peak - pro_off * 2.0).abs() < 1e-9);
    }
}
