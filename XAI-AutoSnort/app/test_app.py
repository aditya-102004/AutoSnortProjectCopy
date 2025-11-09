import os
import json
import pytest
from app import app, feature_names


@pytest.fixture()
def client():
	app.testing = True
	with app.test_client() as client:
		yield client


def _make_form(values):
	return {name: str(val) for name, val in zip(feature_names, values)}


def test_benign_like_input(client):
	# Moderate values, some idle time -> expect BENIGN and no snort_rule
	values = [
		1,    # Protocol (e.g., TCP=1)
		500,  # Total Length of Fwd Packets
		200,  # Bwd Packet Length Max
		100,  # Bwd Packet Length Mean
		50,   # Bwd Packet Length Std
		10,   # Flow IAT Std
		20,   # Flow IAT Max
		8,    # Fwd IAT Std
		15,   # Fwd IAT Max
		300,  # Max Packet Length
		150,  # Packet Length Mean
		60,   # Packet Length Std
		5000, # Packet Length Variance
		0,    # PSH Flag Count
		140,  # Average Packet Size
		120,  # Avg Bwd Segment Size
		1000, # Subflow Fwd Bytes
		50,   # Idle Mean
		200,  # Idle Max
		10,   # Idle Min
	]
	resp = client.post('/', data=_make_form(values), follow_redirects=True)
	text = resp.get_data(as_text=True)
	assert resp.status_code == 200
	assert 'Generated Snort Rule' not in text


def test_ddos_like_input(client):
	# High volume, low idle, UDP-like (Protocol=2) -> expect attack and snort rule
	values = [
		2,       # Protocol (UDP)
		100000,  # Total Length of Fwd Packets
		1500,    # Bwd Packet Length Max
		1200,    # Bwd Packet Length Mean
		300,     # Bwd Packet Length Std
		1,       # Flow IAT Std
		2,       # Flow IAT Max
		1,       # Fwd IAT Std
		2,       # Fwd IAT Max
		1500,    # Max Packet Length
		1200,    # Packet Length Mean
		250,     # Packet Length Std
		70000,   # Packet Length Variance
		10,      # PSH Flag Count
		1300,    # Average Packet Size
		1100,    # Avg Bwd Segment Size
		1000000, # Subflow Fwd Bytes
		0,       # Idle Mean
		0,       # Idle Max
		0,       # Idle Min
	]
	resp = client.post('/', data=_make_form(values), follow_redirects=True)
	text = resp.get_data(as_text=True)
	assert resp.status_code == 200
	assert 'Generated Snort Rule' in text


