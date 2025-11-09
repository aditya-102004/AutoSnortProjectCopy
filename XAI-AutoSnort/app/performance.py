from typing import Dict

MANUAL_BENCHMARK_SECONDS = 1800  # 30 minutes


def measure_performance(start_time: float, end_time: float) -> Dict[str, float]:
	"""Measure automated generation time and efficiency gain vs manual benchmark.

	Returns a dict with automated_time_ms, manual_time_min, efficiency_gain_percent.
	"""
	automated_seconds = max(0.0, float(end_time - start_time))
	automated_ms = round(automated_seconds * 1000.0, 2)
	manual_minutes = round(MANUAL_BENCHMARK_SECONDS / 60.0, 2)

	if MANUAL_BENCHMARK_SECONDS <= 0:
		efficiency = 0.0
	else:
		efficiency = round(
			max(0.0, (1.0 - (automated_seconds / MANUAL_BENCHMARK_SECONDS))) * 100.0,
			2,
		)

	return {
		"automated_time_ms": automated_ms,
		"manual_time_min": manual_minutes,
		"efficiency_gain_percent": efficiency,
	} 