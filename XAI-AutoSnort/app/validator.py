import re
from typing import Dict, Optional
import pandas as pd


def _parse_rule_condition(rule_string: str) -> Optional[Dict[str, str]]:
	"""Extract a simple condition of the form 'feature OP value' from a Snort-like rule content.

	Supports operators: >, <, >=, <=, =
	Searches within quotes first (e.g., content:"serror_rate > 0.9"), then falls back to entire rule string.
	Returns dict with keys: feature, operator, value (float-as-str). Returns None if not found.
	"""
	if not rule_string:
		return None

	pattern = r"([A-Za-z0-9_]+)\s*(>=|<=|=|>|<)\s*([-+]?\d*\.?\d+(?:[eE][-+]?\d+)?)"

	# Prefer content:"..." blocks
	content_blocks = re.findall(r'content:"([^"]+)"', rule_string)
	search_areas = content_blocks if content_blocks else [rule_string]

	for text in search_areas:
		match = re.search(pattern, text)
		if match:
			feature, operator, value = match.groups()
			return {"feature": feature, "operator": operator, "value": value}
	return None


def _compare(value: float, operator: str, threshold: float) -> bool:
	if operator == ">":
		return value > threshold
	if operator == "<":
		return value < threshold
	if operator == ">=":
		return value >= threshold
	if operator == "<=":
		return value <= threshold
	if operator == "=":
		return value == threshold
	return False


def _rate_from_matches(matches: int, total: int) -> float:
	if total <= 0:
		return 0.0
	return round((matches / total) * 100.0, 2)


def validate_rule(rule_string: str, malicious_df: pd.DataFrame, benign_df: pd.DataFrame) -> Dict[str, float]:
	"""Validate a generated rule against malicious and benign datasets.

	- Parses a simple threshold condition from the rule (feature OP value)
	- Computes detection rate on malicious_df
	- Computes false positive rate on benign_df
	"""
	parsed = _parse_rule_condition(rule_string)
	if not parsed:
		return {"detection_rate": 0.0, "false_positive_rate": 0.0}

	feature = parsed["feature"]
	operator = parsed["operator"]
	try:
		threshold = float(parsed["value"])
	except ValueError:
		return {"detection_rate": 0.0, "false_positive_rate": 0.0}

	# If the feature is missing in provided datasets, return zeros
	if feature not in malicious_df.columns or feature not in benign_df.columns:
		return {"detection_rate": 0.0, "false_positive_rate": 0.0}

	# Coerce to numeric (errors='coerce' will turn bad values to NaN)
	mal_vals = pd.to_numeric(malicious_df[feature], errors='coerce')
	ben_vals = pd.to_numeric(benign_df[feature], errors='coerce')

	mal_total = mal_vals.notna().sum()
	ben_total = ben_vals.notna().sum()

	mal_matches = int((mal_vals.dropna().apply(lambda v: _compare(float(v), operator, threshold))).sum())
	ben_matches = int((ben_vals.dropna().apply(lambda v: _compare(float(v), operator, threshold))).sum())

	return {
		"detection_rate": _rate_from_matches(mal_matches, mal_total),
		"false_positive_rate": _rate_from_matches(ben_matches, ben_total),
	}