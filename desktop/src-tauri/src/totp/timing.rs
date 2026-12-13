pub fn adjusted_time(now_ms: u64, offset: i64) -> Result<u64, String> {
    let now = i64::try_from(now_ms / 1000).map_err(|_| "本机时间无效")?;
    now.checked_add(offset)
        .and_then(|time| u64::try_from(time).ok())
        .ok_or_else(|| "网关校时结果无效".into())
}

// The cached gateway clock offset has only second precision. Avoid both
// submitting a nearly expired code and sending the next code too early.
pub fn generation_delay_ms(now_ms: u64, offset: i64, period: u64) -> Result<u64, String> {
    if !(1..=300).contains(&period) {
        return Err("验证码周期无效".into());
    }
    let phase = (adjusted_time(now_ms, offset)? % period) * 1000 + now_ms % 1000;
    let period_ms = period * 1000;
    let guard = 2000.min(period_ms / 4);
    Ok(if phase < guard {
        guard - phase
    } else if phase >= period_ms - guard {
        period_ms - phase + guard
    } else {
        0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_across_both_rollovers_and_preserves_milliseconds() {
        for boundary in [30_000, 60_000] {
            for delta in [0, 374, 1999] {
                assert_eq!(
                    generation_delay_ms(boundary + delta, 0, 30),
                    Ok(2000 - delta)
                );
                assert_eq!(
                    generation_delay_ms(boundary - delta, 0, 30),
                    Ok(2000 + delta)
                );
            }
            assert_eq!(generation_delay_ms(boundary - 2001, 0, 30), Ok(0));
            assert_eq!(generation_delay_ms(boundary - 2000, 0, 30), Ok(4000));
            assert_eq!(generation_delay_ms(boundary + 2000, 0, 30), Ok(0));
        }
    }

    #[test]
    fn uses_gateway_time_and_bounds_short_periods() {
        assert_eq!(generation_delay_ms(88_500, 2, 90), Ok(1500));
        assert_eq!(generation_delay_ms(91_500, -2, 90), Ok(2500));
        assert_eq!(generation_delay_ms(750, 0, 1), Ok(500));
        assert_eq!(generation_delay_ms(1250, 0, 1), Ok(0));
        assert!(generation_delay_ms(0, -1, 30).is_err());
        assert!(generation_delay_ms(0, 0, 0).is_err());
        assert!(generation_delay_ms(0, 0, 301).is_err());
    }
}
