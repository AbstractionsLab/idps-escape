#!/usr/bin/env python3
"""
Unit tests for RADAR Active Response script (radar_ar.py)
Tests the RiskEngine class and its risk calculation logic.
"""

import json

import pytest
import importlib.util
import importlib.machinery
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock


def load_radar_ar_module():
    """Load radar_ar.py as a module for testing."""
    repo_root = Path(__file__).resolve().parents[2]
    script_path = repo_root / "scenarios" / "active_responses" / "radar_ar.py"
    assert script_path.exists(), f"Script not found at: {script_path}"

    loader = importlib.machinery.SourceFileLoader("radar_ar_under_test", str(script_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


@pytest.fixture
def radar_ar():
    """Fixture to load the radar_ar module."""
    return load_radar_ar_module()


@pytest.fixture
def mock_logger(radar_ar):
    """Create a mock logger for testing."""
    logger = Mock(spec=radar_ar.Logger)
    logger.log = Mock()
    return logger


@pytest.fixture
def risk_engine(radar_ar, mock_logger):
    """Create a RiskEngine instance with mock logger."""
    return radar_ar.RiskEngine(mock_logger)


class TestRiskEngine:
    """Test suite for RiskEngine class."""

    def test_signature_likelihood_scalar(self, risk_engine):
        """Test _signature_likelihood with scalar value."""
        cfg = {"signature_likelihood": 0.75}
        alert = {"rule": {"id": "100900"}}
        
        likelihood = risk_engine._signature_likelihood(cfg, alert)
        assert likelihood == 0.75

    def test_signature_likelihood_list_match(self, risk_engine):
        """Test _signature_likelihood with list config and matching rule."""
        cfg = {
            "signature_likelihood": [
                {"rule_id": ["100900", "100901"], "weight": 0.8},
                {"rule_id": ["100020", "100021"], "weight": 0.5},
            ]
        }
        alert = {"rule": {"id": "100900"}}
        
        likelihood = risk_engine._signature_likelihood(cfg, alert)
        assert likelihood == 0.8

    def test_signature_likelihood_list_no_match(self, risk_engine):
        """Test _signature_likelihood with list config but no matching rule."""
        cfg = {
            "signature_likelihood": [
                {"rule_id": ["100900", "100901"], "weight": 0.8},
            ]
        }
        alert = {"rule": {"id": "999999"}}
        
        likelihood = risk_engine._signature_likelihood(cfg, alert)
        assert likelihood == 0.0

    def test_signature_likelihood_single_rule_id(self, risk_engine):
        """Test _signature_likelihood with single rule_id (not a list)."""
        cfg = {
            "signature_likelihood": [
                {"rule_id": "100900", "weight": 0.6},
            ]
        }
        alert = {"rule": {"id": "100900"}}
        
        likelihood = risk_engine._signature_likelihood(cfg, alert)
        assert likelihood == 0.6

    def test_signature_likelihood_missing_rule_id(self, risk_engine):
        """Test _signature_likelihood when alert has no rule id with scalar config."""
        cfg = {"signature_likelihood": 0.75}
        alert = {}
        
        # With scalar config, likelihood is returned regardless of rule presence
        likelihood = risk_engine._signature_likelihood(cfg, alert)
        assert likelihood == 0.75
    
    def test_signature_likelihood_list_missing_rule_id(self, risk_engine):
        """Test _signature_likelihood when alert has no rule id with list config."""
        cfg = {
            "signature_likelihood": [
                {"rule_id": ["100900", "100901"], "weight": 0.8},
            ]
        }
        alert = {}
        
        # With list config and missing rule, should return 0.0
        likelihood = risk_engine._signature_likelihood(cfg, alert)
        assert likelihood == 0.0

    def test_signature_likelihood_rule_group_match(self, risk_engine):
        """Test _signature_likelihood with list config and matching rule_group."""
        cfg = {
            "signature_likelihood": [
                {"rule_group": "vulnerability-detector", "weight": 0.5},
            ]
        }
        alert = {"rule": {"id": "23502", "groups": ["vulnerability-detector"]}}

        likelihood = risk_engine._signature_likelihood(cfg, alert)
        assert likelihood == 0.5

    def test_signature_likelihood_rule_id_before_rule_group(self, risk_engine):
        """Test _signature_likelihood picks a specific rule_id entry over a later, more general rule_group entry."""
        cfg = {
            "signature_likelihood": [
                {"rule_id": "23506", "weight": 0.9},
                {"rule_group": "vulnerability-detector", "weight": 0.5},
            ]
        }
        alert = {"rule": {"id": "23506", "groups": ["vulnerability-detector"]}}

        likelihood = risk_engine._signature_likelihood(cfg, alert)
        assert likelihood == 0.9

    def test_signature_likelihood_catch_all_default(self, risk_engine):
        """Test _signature_likelihood falls back to a trailing entry with neither rule_id nor rule_group."""
        cfg = {
            "signature_likelihood": [
                {"rule_id": "23506", "weight": 0.9},
                {"rule_group": "vulnerability-detector", "weight": 0.5},
                {"weight": 0.3},
            ]
        }
        alert = {"rule": {"id": "999999", "groups": ["unrelated_group"]}}

        likelihood = risk_engine._signature_likelihood(cfg, alert)
        assert likelihood == 0.3

    def test_compute_signature_only(self, risk_engine, radar_ar):
        """Test compute with signature detection only (no AD)."""
        scenario = {
            "name": "test_scenario",
            "detection": "signature",
            "config": {
                "w_ad": 0.0,
                "w_sig": 0.8,
                "w_cti": 0.2,
                "signature_likelihood": 0.8,
                "signature_impact": 0.6,
                "risk_threshold": 0.51,
                "tiers": {"tier1_min": 0.0, "tier1_max": 0.33, "tier2_max": 0.66}
            },
            "alert": {"rule": {"id": "100900"}}
        }
        
        result = risk_engine.compute(scenario, 0.0, None, None)
        
        # S = 0.8 * 0.6 = 0.48
        # R = 0.0 * 0 + 0.8 * 0.48 + 0.2 * 0 = 0.384
        assert result["risk_score"] == pytest.approx(0.384, abs=0.001)
        assert result["tier"] == 2  # 0.33 <= 0.384 < 0.66
        assert result["components"]["signature_risk_S"] == pytest.approx(0.48, abs=0.001)
        assert result["components"]["anomaly_component"] == 0.0

    def test_compute_ad_only(self, risk_engine):
        """Test compute with anomaly detection only (no signature)."""
        scenario = {
            "name": "test_scenario",
            "detection": "ad",
            "config": {
                "w_ad": 0.9,
                "w_sig": 0.0,
                "w_cti": 0.1,
                "signature_likelihood": 0.0,
                "signature_impact": 0.0,
                "risk_threshold": 0.51,
                "tiers": {"tier1_min": 0.0, "tier1_max": 0.33, "tier2_max": 0.66}
            },
            "alert": {"rule": {"id": "100309"}}
        }
        ad_grade = 0.62
        ad_conf = 0.74
        
        result = risk_engine.compute(scenario, 0.0, ad_grade, ad_conf)
        
        # A = 0.62 * 0.74 = 0.4588
        # R = 0.9 * 0.4588 + 0.0 * 0 + 0.1 * 0 = 0.41292
        assert result["risk_score"] == pytest.approx(0.41292, abs=0.001)
        assert result["tier"] == 2
        assert result["components"]["anomaly_intensity_A"] == pytest.approx(0.4588, abs=0.001)
        assert result["components"]["signature_component"] == 0.0

    def test_compute_hybrid_detection(self, risk_engine):
        """Test compute with both AD and signature components (hybrid)."""
        scenario = {
            "name": "test_scenario",
            "detection": "hybrid",
            "config": {
                "w_ad": 0.3,
                "w_sig": 0.4,
                "w_cti": 0.3,
                "signature_likelihood": 0.5,
                "signature_impact": 0.7,
                "risk_threshold": 0.51,
                "tiers": {"tier1_min": 0.0, "tier1_max": 0.33, "tier2_max": 0.66}
            },
            "alert": {"rule": {"id": "210012"}}
        }
        ad_grade = 0.60
        ad_conf = 0.70
        
        result = risk_engine.compute(scenario, 0.8, ad_grade, ad_conf)
        
        # A = 0.60 * 0.70 = 0.42
        # S = 0.5 * 0.7 = 0.35
        # T = 0.8
        # R = 0.3 * 0.42 + 0.4 * 0.35 + 0.3 * 0.8
        # R = 0.126 + 0.14 + 0.24 = 0.506
        assert result["risk_score"] == pytest.approx(0.506, abs=0.001)
        assert result["tier"] == 2
        assert result["components"]["anomaly_component"] == pytest.approx(0.126, abs=0.001)
        assert result["components"]["signature_component"] == pytest.approx(0.14, abs=0.001)
        assert result["components"]["cti_component"] == pytest.approx(0.24, abs=0.001)

    def test_compute_spec_example(self, risk_engine):
        """Test compute with exact example from radar-risk-math.md spec."""
        scenario = {
            "name": "test_scenario",
            "detection": "hybrid",
            "config": {
                "w_ad": 0.4,
                "w_sig": 0.4,
                "w_cti": 0.2,
                "signature_likelihood": 0.4,
                "signature_impact": 0.9,
                "risk_threshold": 0.51,
                "tiers": {"tier1_min": 0.0, "tier1_max": 0.33, "tier2_max": 0.66}
            },
            "alert": {"rule": {"id": "test"}}
        }
        ad_grade = 0.62
        ad_conf = 0.74
        
        result = risk_engine.compute(scenario, 0.76, ad_grade, ad_conf)
        
        # From spec:
        # A = 0.62 * 0.74 = 0.4588
        # S = 0.4 * 0.9 = 0.36
        # T = 0.76 (pre-computed by DECIPHER analyze endpoint)
        # R = 0.4*0.4588 + 0.4*0.36 + 0.2*0.76 = 0.4795
        assert result["risk_score"] == pytest.approx(0.4795, abs=0.001)
        assert result["tier"] == 2  # Medium risk
        assert result["components"]["anomaly_intensity_A"] == pytest.approx(0.4588, abs=0.001)
        assert result["components"]["signature_risk_S"] == pytest.approx(0.36, abs=0.001)
        assert result["components"]["cti_score_T"] == pytest.approx(0.76, abs=0.001)

    def test_compute_tier_1_low_risk(self, risk_engine):
        """Test tier assignment for low risk (tier 1)."""
        scenario = {
            "name": "test_scenario",
            "detection": "signature",
            "config": {
                "w_ad": 0.0,
                "w_sig": 1.0,
                "w_cti": 0.0,
                "signature_likelihood": 0.2,
                "signature_impact": 0.5,
                "risk_threshold": 0.51,
                "tiers": {"tier1_min": 0.0, "tier1_max": 0.33, "tier2_max": 0.66}
            },
            "alert": {"rule": {"id": "test"}}
        }
        
        result = risk_engine.compute(scenario, 0.0, None, None)
        
        # S = 0.2 * 0.5 = 0.1
        # R = 1.0 * 0.1 = 0.1 < 0.33
        assert result["risk_score"] == 0.1
        assert result["tier"] == 1

    def test_compute_tier_0_below_min(self, risk_engine):
        """Test tier 0 when risk score is below tier1_min."""
        scenario = {
            "name": "test_scenario",
            "detection": "signature",
            "config": {
                "w_ad": 0.0,
                "w_sig": 1.0,
                "w_cti": 0.0,
                "signature_likelihood": 0.05,
                "signature_impact": 0.1,
                "risk_threshold": 0.51,
                "tiers": {"tier1_min": 0.1, "tier1_max": 0.33, "tier2_max": 0.66}
            },
            "alert": {"rule": {"id": "test"}}
        }

        result = risk_engine.compute(scenario, 0.0, None, None)

        # R = 0.05 * 0.1 = 0.005 < tier1_min=0.1
        assert result["risk_score"] == pytest.approx(0.005, abs=0.001)
        assert result["tier"] == 0

    def test_compute_tier_boundary_at_tier1_min(self, risk_engine):
        """Test that R == tier1_min is classified as tier 1, not tier 0."""
        scenario = {
            "name": "test_scenario",
            "detection": "signature",
            "config": {
                "w_ad": 0.0,
                "w_sig": 1.0,
                "w_cti": 0.0,
                "signature_likelihood": 1.0,
                "signature_impact": 0.1,
                "risk_threshold": 0.0,
                "tiers": {"tier1_min": 0.1, "tier1_max": 0.33, "tier2_max": 0.66}
            },
            "alert": {"rule": {"id": "test"}}
        }

        result = risk_engine.compute(scenario, 0.0, None, None)

        # R = 1.0 * 0.1 = 0.1 == tier1_min; boundary is exclusive (< t1_min → tier 0)
        assert result["risk_score"] == pytest.approx(0.1, abs=0.001)
        assert result["tier"] == 1

    def test_compute_tier_boundary_at_tier1_max(self, risk_engine):
        """Test that R == tier1_max is classified as tier 2, not tier 1."""
        scenario = {
            "name": "test_scenario",
            "detection": "signature",
            "config": {
                "w_ad": 0.0,
                "w_sig": 1.0,
                "w_cti": 0.0,
                "signature_likelihood": 1.0,
                "signature_impact": 0.33,
                "risk_threshold": 0.0,
                "tiers": {"tier1_min": 0.0, "tier1_max": 0.33, "tier2_max": 0.66}
            },
            "alert": {"rule": {"id": "test"}}
        }

        result = risk_engine.compute(scenario, 0.0, None, None)

        # R = 0.33 == tier1_max; boundary is exclusive (< t1_max → tier 1)
        assert result["risk_score"] == pytest.approx(0.33, abs=0.001)
        assert result["tier"] == 2

    def test_compute_tier_boundary_at_tier2_max(self, risk_engine):
        """Test that R == tier2_max is classified as tier 3, not tier 2."""
        scenario = {
            "name": "test_scenario",
            "detection": "signature",
            "config": {
                "w_ad": 0.0,
                "w_sig": 1.0,
                "w_cti": 0.0,
                "signature_likelihood": 1.0,
                "signature_impact": 0.66,
                "risk_threshold": 0.0,
                "tiers": {"tier1_min": 0.0, "tier1_max": 0.33, "tier2_max": 0.66}
            },
            "alert": {"rule": {"id": "test"}}
        }

        result = risk_engine.compute(scenario, 0.0, None, None)

        # R = 0.66 == tier2_max; boundary is exclusive (< t2_max → tier 2)
        assert result["risk_score"] == pytest.approx(0.66, abs=0.001)
        assert result["tier"] == 3

    def test_compute_tier_0_unreachable_with_default_tier1_min(self, risk_engine):
        """Test that tier 0 is unreachable when tier1_min=0.0 (default)."""
        scenario = {
            "name": "test_scenario",
            "detection": "signature",
            "config": {
                "w_ad": 0.0,
                "w_sig": 1.0,
                "w_cti": 0.0,
                "signature_likelihood": 0.0,
                "signature_impact": 0.0,
                "risk_threshold": 0.0,
                "tiers": {"tier1_min": 0.0, "tier1_max": 0.33, "tier2_max": 0.66}
            },
            "alert": {"rule": {"id": "test"}}
        }

        result = risk_engine.compute(scenario, 0.0, None, None)

        # R = 0.0; with tier1_min=0.0, condition is R < 0.0 which is never true
        assert result["risk_score"] == 0.0
        assert result["tier"] == 1

    def test_compute_tier_3_high_risk(self, risk_engine):
        """Test tier assignment for high risk (tier 3)."""
        scenario = {
            "name": "test_scenario",
            "detection": "ad",
            "config": {
                "w_ad": 0.9,
                "w_sig": 0.0,
                "w_cti": 0.1,
                "signature_likelihood": 0.0,
                "signature_impact": 0.0,
                "risk_threshold": 0.51,
                "tiers": {"tier1_min": 0.0, "tier1_max": 0.33, "tier2_max": 0.66}
            },
            "alert": {"rule": {"id": "test"}}
        }
        ad_grade = 0.9
        ad_conf = 0.9
        
        result = risk_engine.compute(scenario, 1.0, ad_grade, ad_conf)
        
        # A = 0.9 * 0.9 = 0.81
        # T = 1.0
        # R = 0.9 * 0.81 + 0.1 * 1.0 = 0.729 + 0.1 = 0.829 >= 0.66
        assert result["risk_score"] == pytest.approx(0.829, abs=0.001)
        assert result["tier"] == 3

    def test_compute_clamping_above_1(self, risk_engine):
        """Test that risk score is clamped to [0,1] range (upper bound)."""
        scenario = {
            "name": "test_scenario",
            "detection": "signature",
            "config": {
                "w_ad": 0.5,
                "w_sig": 0.5,
                "w_cti": 0.5,  # Intentionally > 1.0 to test clamping
                "signature_likelihood": 1.0,
                "signature_impact": 1.0,
                "risk_threshold": 0.51,
                "tiers": {"tier1_min": 0.0, "tier1_max": 0.33, "tier2_max": 0.66}
            },
            "alert": {"rule": {"id": "test"}}
        }
        
        result = risk_engine.compute(scenario, 1.0, None, None)
        
        # Without clamping: R = 0.5 * 1.0 + 0.5 * 1.0 = 1.5
        # With clamping: R = 1.0
        assert result["risk_score"] <= 1.0

    def test_compute_components_detail(self, risk_engine):
        """Test that components dict contains all expected fields."""
        scenario = {
            "name": "test_scenario",
            "detection": "hybrid",
            "config": {
                "w_ad": 0.3,
                "w_sig": 0.4,
                "w_cti": 0.3,
                "signature_likelihood": 0.5,
                "signature_impact": 0.7,
                "risk_threshold": 0.51,
                "tiers": {"tier1_min": 0.0, "tier1_max": 0.33, "tier2_max": 0.66}
            },
            "alert": {"rule": {"id": "test"}}
        }
        ad_grade = 0.6
        ad_conf = 0.7
        
        result = risk_engine.compute(scenario, 0.5, ad_grade, ad_conf)
        
        # Check all expected component fields exist
        assert "anomaly_component" in result["components"]
        assert "anomaly_intensity_A" in result["components"]
        assert "anomaly_grade" in result["components"]
        assert "anomaly_confidence" in result["components"]
        assert "signature_component" in result["components"]
        assert "signature_risk_S" in result["components"]
        assert "signature_likelihood" in result["components"]
        assert "signature_impact" in result["components"]
        assert "cti_component" in result["components"]
        assert "cti_score_T" in result["components"]
        assert "risk_score" in result["components"]
        
        # Verify values are rounded to 6 decimals
        assert result["components"]["anomaly_grade"] == 0.6
        assert result["components"]["anomaly_confidence"] == 0.7


class TestHelperFunctions:
    """Test suite for helper functions."""

    def test_to_float(self, radar_ar):
        """Test _to_float helper function."""
        assert radar_ar._to_float(0.5, 0.0) == 0.5
        assert radar_ar._to_float(5, 0.0) == 5.0
        assert radar_ar._to_float("0.75", 0.0) == 0.75
        assert radar_ar._to_float("invalid", 0.0) == 0.0
        assert radar_ar._to_float(None, 1.0) == 1.0

    def test_parse_bool(self, radar_ar):
        """Test _parse_bool helper function."""
        assert radar_ar._parse_bool("true") is True
        assert radar_ar._parse_bool("1") is True
        assert radar_ar._parse_bool("yes") is True
        assert radar_ar._parse_bool("on") is True
        assert radar_ar._parse_bool("false") is False
        assert radar_ar._parse_bool("0") is False
        assert radar_ar._parse_bool(None) is False
        assert radar_ar._parse_bool(None, True) is True

    def test_get_tier_boundaries(self, radar_ar):
        """Test _get_tier_boundaries helper function."""
        cfg = {"tiers": {"tier1_min": 0.05, "tier1_max": 0.33, "tier2_max": 0.66}}
        t1_min, t1_max, t2_max = radar_ar._get_tier_boundaries(cfg)
        assert t1_min == 0.05
        assert t1_max == 0.33
        assert t2_max == 0.66

    def test_get_tier_boundaries_defaults(self, radar_ar):
        """Test _get_tier_boundaries with missing config."""
        cfg = {}
        t1_min, t1_max, t2_max = radar_ar._get_tier_boundaries(cfg)
        assert t1_min == 0.0
        assert t1_max == 0.33
        assert t2_max == 0.66

    def test_get_tier_boundaries_clamping(self, radar_ar):
        """Test _get_tier_boundaries clamping to valid ranges."""
        cfg = {"tiers": {"tier1_min": -0.1, "tier1_max": -0.5, "tier2_max": 1.5}}
        t1_min, t1_max, t2_max = radar_ar._get_tier_boundaries(cfg)
        assert t1_min == 0.0
        assert t1_max >= t1_min
        assert t2_max == 1.0

    def test_get_tier_boundaries_inverted(self, radar_ar):
        """Test _get_tier_boundaries when tier2_max < tier1_max."""
        cfg = {"tiers": {"tier1_min": 0.0, "tier1_max": 0.8, "tier2_max": 0.5}}
        t1_min, t1_max, t2_max = radar_ar._get_tier_boundaries(cfg)
        assert t2_max >= t1_max

    def test_get_tier_boundaries_tier1_min_exceeds_tier1_max(self, radar_ar):
        """Test _get_tier_boundaries when tier1_min > tier1_max forces t1_max up."""
        cfg = {"tiers": {"tier1_min": 0.5, "tier1_max": 0.2, "tier2_max": 0.66}}
        t1_min, t1_max, t2_max = radar_ar._get_tier_boundaries(cfg)
        assert t1_max >= t1_min


class TestActionPlanner:
    """Test suite for ActionPlanner tier-based logic."""

    def _make_decision(self, tier: int, allow_mitigation: bool = False, mitigations_tier2: list = None, mitigations_tier3: list = None):
        return {
            "scenario": {
                "config": {
                    "allow_mitigation": allow_mitigation,
                    "mitigations_tier2": mitigations_tier2 or [],
                    "mitigations_tier3": mitigations_tier3 or [],
                }
            },
            "risk": {"tier": tier},
        }

    def test_tier_0_no_email_no_mitigations(self, radar_ar, mock_logger):
        """Tier 0 should suppress email and produce no mitigations."""
        planner = radar_ar.ActionPlanner(mock_logger)
        planned = planner.plan(self._make_decision(tier=0, allow_mitigation=True, mitigations_tier2=["firewall-drop"], mitigations_tier3=["firewall-drop", "lock_user_linux.sh"]))
        assert planned["notify_email"] is False
        assert planned["mitigations"] == []

    def test_tier_1_email_no_mitigations(self, radar_ar, mock_logger):
        """Tier 1 should send email but never trigger mitigations."""
        planner = radar_ar.ActionPlanner(mock_logger)
        planned = planner.plan(self._make_decision(tier=1, allow_mitigation=True, mitigations_tier2=["firewall-drop"], mitigations_tier3=["firewall-drop", "lock_user_linux.sh"]))
        assert planned["notify_email"] is True
        assert planned["mitigations"] == []

    def test_tier_2_email_and_mild_mitigations(self, radar_ar, mock_logger):
        """Tier 2 with allow_mitigation=True should send email and trigger only mild mitigations."""
        planner = radar_ar.ActionPlanner(mock_logger)
        planned = planner.plan(self._make_decision(tier=2, allow_mitigation=True, mitigations_tier2=["firewall-drop"], mitigations_tier3=["firewall-drop", "lock_user_linux.sh"]))
        assert planned["notify_email"] is True
        assert planned["mitigations"] == ["firewall-drop"]

    def test_tier_2_email_no_mitigations_when_not_allowed(self, radar_ar, mock_logger):
        """Tier 2 with allow_mitigation=False should send email but no mitigations."""
        planner = radar_ar.ActionPlanner(mock_logger)
        planned = planner.plan(self._make_decision(tier=2, allow_mitigation=False, mitigations_tier2=["firewall-drop"], mitigations_tier3=["firewall-drop", "lock_user_linux.sh"]))
        assert planned["notify_email"] is True
        assert planned["mitigations"] == []

    def test_tier_3_email_and_harsh_mitigations(self, radar_ar, mock_logger):
        """Tier 3 with allow_mitigation=True should send email and trigger full harsh mitigations."""
        planner = radar_ar.ActionPlanner(mock_logger)
        planned = planner.plan(self._make_decision(tier=3, allow_mitigation=True, mitigations_tier2=["firewall-drop"], mitigations_tier3=["firewall-drop", "lock_user_linux.sh"]))
        assert planned["notify_email"] is True
        assert planned["mitigations"] == ["firewall-drop", "lock_user_linux.sh"]

    def test_tier_3_harsh_mitigations_are_superset_of_tier_2(self, radar_ar, mock_logger):
        """Tier 3 mitigations must be a superset of tier 2 mitigations."""
        planner = radar_ar.ActionPlanner(mock_logger)
        t2 = planner.plan(self._make_decision(tier=2, allow_mitigation=True, mitigations_tier2=["firewall-drop"], mitigations_tier3=["firewall-drop", "lock_user_linux.sh"]))
        t3 = planner.plan(self._make_decision(tier=3, allow_mitigation=True, mitigations_tier2=["firewall-drop"], mitigations_tier3=["firewall-drop", "lock_user_linux.sh"]))
        assert set(t2["mitigations"]).issubset(set(t3["mitigations"]))


def _drive_run(radar_ar, monkeypatch, scenario, *, decipher_ok=True, tier=0, fusion=None, compute=None):
    """Run RadarActiveResponse.run() on one identified scenario with every
    collaborator mocked. Returns the mocks for assertions."""
    alert = scenario["alert"]
    ar = radar_ar.RadarActiveResponse.__new__(radar_ar.RadarActiveResponse)
    ar.logger = Mock()
    ar.cfg_loader = Mock(load=Mock(return_value={"scenarios": {}}))
    ar.input_handler = Mock(read_alert=Mock(return_value=alert))
    strategy = radar_ar.BaseScenario(ar.logger, Mock())
    monkeypatch.setattr(strategy, "collect_context", lambda s: {"iocs": {}, "window": {}, "events": [], "effective_agent": ""})
    ar.strategies = Mock(get=Mock(return_value=strategy))
    ar.decipher = Mock(health_check=Mock(return_value=decipher_ok),
                       analyze=Mock(return_value={"ok": True, "cti_score_T": 0.0, "labels": [], "misp_events": [],
                                                  "identified_scanners": None, "case_id": None, "case_url": None, "raw": {}}),
                       create_incident=Mock(return_value={"ok": True, "case_id": "1", "case_url": "u", "raw": {}}))
    ar.fusion = fusion or Mock(correlate=Mock(return_value=None))
    ar.risk_engine = Mock(compute=compute or (lambda *a, **k: {"risk_score": 0.5, "tier": tier, "components": {}}))
    ar.planner = Mock(plan=Mock(return_value={"mitigations": [], "notify_email": False}))
    ar.executor = Mock(execute=Mock(return_value={}))
    ar.email = Mock()
    monkeypatch.setattr(radar_ar, "ScenarioIdentifier", lambda logger, cfg: Mock(identify=Mock(return_value=scenario)))
    monkeypatch.setattr(radar_ar.AdAlertOrigin, "verify", staticmethod(lambda a, l: True))
    monkeypatch.setattr(radar_ar, "NeverBlock", lambda *a, **k: Mock())
    assert ar.run() == 0
    return ar


class TestDecipherIncidentGate:
    """DECIPHER incident creation is gated on tier >= 1, through run() itself."""

    @staticmethod
    def _scenario():
        return {
            "name": "suspicious_login", "detection": "signature", "matched_by": "rule_id",
            "config": {"allow_mitigation": True, "mitigations_tier2": [], "mitigations_tier3": ["firewall-drop"]},
            "alert": {"id": "1", "timestamp": "2025-12-08T13:03:00.000+0000",
                      "rule": {"id": "210020", "level": 10, "description": "test", "groups": []},
                      "agent": {"id": "001", "name": "edge.vm"}},
        }

    def test_incident_not_created_at_tier_0(self, radar_ar, monkeypatch):
        ar = _drive_run(radar_ar, monkeypatch, self._scenario(), tier=0)
        ar.decipher.create_incident.assert_not_called()

    @pytest.mark.parametrize("tier", [1, 2, 3])
    def test_incident_created_at_tier_1_and_above(self, radar_ar, monkeypatch, tier):
        ar = _drive_run(radar_ar, monkeypatch, self._scenario(), tier=tier)
        ar.decipher.create_incident.assert_called_once()

    def test_incident_not_created_when_decipher_is_down(self, radar_ar, monkeypatch):
        ar = _drive_run(radar_ar, monkeypatch, self._scenario(), tier=3, decipher_ok=False)
        ar.decipher.create_incident.assert_not_called()


class TestScenarioIdentifier:
    """Test suite for ScenarioIdentifier rule_id and rule_group matching."""

    def test_identify_by_rule_group(self, radar_ar, mock_logger):
        """Test identify matches a scenario by rule_group when the rule_id isn't individually listed."""
        cfg = {
            "scenarios": {
                "default": {"signature": {"rule_groups": ["authentication_failures"]}},
            }
        }
        identifier = radar_ar.ScenarioIdentifier(mock_logger, cfg)
        result = identifier.identify({"rule": {"id": "5760", "groups": ["authentication_failures", "sshd"]}})
        assert result["name"] == "default"
        assert result["detection"] == "signature"
        assert result["matched_by"] == "rule_group"
        assert result["matched_group"] == "authentication_failures"


class TestRegistry:
    """Test suite for the scenario Registry, particularly that every production
    scenario in ar.yaml/config.yaml actually gets a resolver."""

    def test_linux_resource_utilization_is_registered(self, radar_ar, mock_logger):
        registry = radar_ar.Registry(mock_logger, os_client=None)
        resolver = registry.get("linux_resource_utilization")
        assert isinstance(resolver, radar_ar.LinuxResourceUtilization)
        assert resolver is not registry.get("some_unregistered_scenario")

    def test_linux_resource_utilization_inherits_logvolume_time_window(self, radar_ar, mock_logger):
        registry = radar_ar.Registry(mock_logger, os_client=None)
        resolver = registry.get("linux_resource_utilization")

        scenario = {
            "alert": {
                "data": {
                    "period_start": "2026-01-01T00:00:00+00:00",
                    "period_end": "2026-01-01T00:05:00+00:00",
                },
                "timestamp": "2026-01-01T00:05:00+00:00",
            },
            "config": {},
        }
        t_start, t_end = resolver.resolve_time_window(scenario)
        assert t_start.isoformat() == "2026-01-01T00:00:00+00:00"
        assert t_end.isoformat() == "2026-01-01T00:05:00+00:00"


class TestContextQueryRetry:
    def test_retries_until_events_found(self, radar_ar, mock_logger, monkeypatch):
        monkeypatch.setattr(radar_ar.time, "sleep", lambda _s: None)

        os_client = Mock()
        os_client.indices = "wazuh-alerts-*,wazuh-archives-*"
        os_client.search.side_effect = [[], [], [{"rule": {"id": "100810"}}]]

        strategy = radar_ar.BaseScenario(mock_logger, os_client)
        strategy.context_query_attempts = 3
        strategy.context_query_retry_seconds = 0

        t_start = datetime(2026, 8, 27, 12, 40, tzinfo=timezone.utc)
        t_end = datetime(2026, 8, 27, 12, 45, tzinfo=timezone.utc)
        scenario = {"alert": {}, "config": {}, "name": "default", "detection": "signature"}
        events = strategy._query_events_with_retry(scenario, t_start, t_end, "vm-intern-cyfort-1")

        assert events == [{"rule": {"id": "100810"}}]
        assert os_client.search.call_count == 3

    def test_gives_up_after_configured_attempts(self, radar_ar, mock_logger, monkeypatch):
        monkeypatch.setattr(radar_ar.time, "sleep", lambda _s: None)

        os_client = Mock()
        os_client.indices = "wazuh-alerts-*,wazuh-archives-*"
        os_client.search.return_value = []

        strategy = radar_ar.BaseScenario(mock_logger, os_client)
        strategy.context_query_attempts = 2
        strategy.context_query_retry_seconds = 0

        t_start = datetime(2026, 8, 27, 12, 40, tzinfo=timezone.utc)
        t_end = datetime(2026, 8, 27, 12, 45, tzinfo=timezone.utc)
        scenario = {"alert": {}, "config": {}, "name": "default", "detection": "signature"}
        events = strategy._query_events_with_retry(scenario, t_start, t_end, "vm-intern-cyfort-1")

        assert events == []
        assert os_client.search.call_count == 4

class TestAuditLogFieldNames:
    """SRS-062 requirement #7: the audit entry must carry exactly
    decision_id, rule_id, source_ip, action, tier, result, reason."""

    def test_write_uses_action_field_not_mitigation(self, radar_ar, mock_logger, tmp_path):
        log_path = tmp_path / "active-responses.log"
        audit = radar_ar.AuditLog(mock_logger, log_path)
        audit.write(decision_id="d1", rule_id="100830", source_ip="198.51.100.22",
                    action="firewall-drop", tier=2, result=radar_ar.AuditLog.RESULT_DECLINED,
                    reason="allowlist")

        content = log_path.read_text()
        json_part = content.split(": ", 1)[1]
        import json
        entry = json.loads(json_part)
        assert entry["action"] == "firewall-drop"
        assert "mitigation" not in entry
        assert entry["reason"] == "allowlist"
        assert set(entry.keys()) >= {"decision_id", "rule_id", "source_ip", "action", "tier", "result", "reason"}


class TestBuildArgsTargetValidation:
    """Mitigation targets come from attacker-influenced alert fields."""

    @staticmethod
    def _build(radar_ar, mock_logger, command, iocs, config=None):
        executor = radar_ar.ActionExecutor(mock_logger, Mock())
        return executor._build_args(command, {"config": config or {}}, iocs)

    @pytest.mark.parametrize("user,locked", [
        ("alice", True), ("carol.smith", True), ("ROOT", False), ("admin", False),
        ("-ohax", False), ("bob; rm -rf /", False), ("../x", False),
    ])
    def test_lock_user_drops_root_protected_and_malformed_names(self, radar_ar, mock_logger, user, locked):
        executor = radar_ar.ActionExecutor(mock_logger, Mock())
        scenario = {"config": {"protected_users": ["Admin"]}, "alert": {"data": {"dstuser": user}}}
        args = executor._build_args("lock_user_linux.sh", scenario, {"user": []})
        assert args == ([[user]] if locked else [])

    def test_lock_user_targets_only_the_alerts_own_users(self, radar_ar, mock_logger):
        # Context IOCs hold every user logged on the agent in the window (sudo, other sessions).
        executor = radar_ar.ActionExecutor(mock_logger, Mock())
        scenario = {"config": {}, "alert": {"data": {"dstuser": "victim", "srcip": "203.0.113.7"}}}
        args = executor._build_args("lock_user_linux.sh", scenario, {"user": ["admin2", "victim", "deploy"]})
        assert args == [["victim"]]

    def test_lock_user_without_alert_user_locks_nobody(self, radar_ar, mock_logger):
        executor = radar_ar.ActionExecutor(mock_logger, Mock())
        scenario = {"config": {}, "alert": {"data": {"office365": {"UserId": "x@example.com"}}}}
        assert executor._build_args("lock_user_linux.sh", scenario, {"user": ["alice"]}) == []
        assert executor.last_refusal == "no_alert_user"

    def test_terminate_service_refuses_services_not_allowlisted(self, radar_ar, mock_logger):
        iocs = {"service": ["sshd", "wazuh-agent"], "ip": []}
        assert self._build(radar_ar, mock_logger, "terminate_service.sh", iocs) == []

    def test_terminate_service_picks_allowlisted_service(self, radar_ar, mock_logger):
        iocs = {"service": ["sshd", "nginx.service"], "ip": ["203.0.113.7"]}
        args = self._build(radar_ar, mock_logger, "terminate_service.sh", iocs,
                           {"terminable_services": ["nginx"]})
        assert args == [["nginx"]]

    def test_terminate_service_never_uses_scraped_ips(self, radar_ar, mock_logger):
        iocs = {"service": ["sshd"], "ip": ["127.0.0.1", "0.0.0.0", "not-an-ip", "203.0.113.7"]}
        args = self._build(radar_ar, mock_logger, "terminate_service.sh", iocs,
                           {"terminable_services": ["nginx"]})
        assert args == []

    def test_terminate_service_uses_alert_own_ip(self, radar_ar, mock_logger):
        executor = radar_ar.ActionExecutor(mock_logger, Mock())
        iocs = {"service": [], "ip": ["198.51.100.1"]}
        assert executor._build_args("terminate_service.sh", {"config": {}}, iocs, "203.0.113.7") == [["203.0.113.7"]]
        assert executor._build_args("terminate_service.sh", {"config": {}}, iocs, "127.0.0.1") == []

    def test_terminate_service_rejects_path_like_service_even_if_listed(self, radar_ar, mock_logger):
        iocs = {"service": ["../../tmp/x"], "ip": []}
        args = self._build(radar_ar, mock_logger, "terminate_service.sh", iocs,
                           {"terminable_services": ["../../tmp/x"]})
        assert args == []


class TestNeverBlockAndAlertOwnTarget:

    def _executor(self, radar_ar, mock_logger, cfg=None, env=None, monkeypatch=None):
        if monkeypatch:
            for k in ("RADAR_MANAGER_ADDRESS", "OS_URL", "WAZUH_API_URL"):
                monkeypatch.delenv(k, raising=False)
            for k, v in (env or {}).items():
                monkeypatch.setenv(k, v)
        nb = radar_ar.NeverBlock(mock_logger, cfg or {}, use_env=bool(env))
        return radar_ar.ActionExecutor(mock_logger, Mock(), never_block=nb)

    def test_firewall_drop_uses_alert_ip(self, radar_ar, mock_logger):
        ex = self._executor(radar_ar, mock_logger)
        assert ex._build_args("firewall-drop", {"config": {}}, {"ip": ["198.51.100.9"]}, "203.0.113.7") == [["203.0.113.7"]]

    def test_firewall_drop_never_uses_scraped_ip(self, radar_ar, mock_logger):
        ex = self._executor(radar_ar, mock_logger)
        assert ex._build_args("firewall-drop", {"config": {}}, {"ip": ["198.51.100.9"]}, "") == []
        assert ex.last_refusal == "no_alert_source_ip"

    @pytest.mark.parametrize("ip", ["127.0.0.1", "169.254.1.1", "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "not-an-ip"])
    def test_firewall_drop_refuses_protected_defaults(self, radar_ar, mock_logger, ip):
        ex = self._executor(radar_ar, mock_logger)
        assert ex._build_args("firewall-drop", {"config": {}}, {}, ip) == []

    def test_configured_never_block_cidr(self, radar_ar, mock_logger):
        ex = self._executor(radar_ar, mock_logger, {"global": {"never_block": ["10.0.0.0/24", "2001:db8::/32"]}})
        assert ex._build_args("firewall-drop", {"config": {}}, {}, "10.0.0.1") == []
        assert ex.last_refusal == "never_block"
        assert ex._build_args("firewall-drop", {"config": {}}, {}, "2001:db8::5") == []
        assert ex._build_args("firewall-drop", {"config": {}}, {}, "10.0.1.1") == [["10.0.1.1"]]

    def test_manager_and_indexer_addresses_are_protected(self, radar_ar, mock_logger, monkeypatch):
        ex = self._executor(radar_ar, mock_logger, env={"RADAR_MANAGER_ADDRESS": "192.0.2.10",
                                                        "OS_URL": "https://192.0.2.11:9200",
                                                        "WAZUH_API_URL": "https://localhost:55000"},
                            monkeypatch=monkeypatch)
        for ip in ("192.0.2.10", "192.0.2.11"):
            assert ex._build_args("firewall-drop", {"config": {}}, {}, ip) == []

    def test_terminate_service_ip_path_respects_never_block(self, radar_ar, mock_logger):
        ex = self._executor(radar_ar, mock_logger, {"global": {"never_block": ["203.0.113.0/24"]}})
        assert ex._build_args("terminate_service.sh", {"config": {}}, {"service": [], "ip": []}, "203.0.113.7") == []

    def test_resolve_target_ip_has_no_scraped_fallback(self, radar_ar, mock_logger):
        strat = radar_ar.BaseScenario(mock_logger, Mock())
        scenario = {"alert": {"data": {}}}
        assert strat.resolve_target_ip(scenario, {"iocs": {"ip": ["203.0.113.7"]}}) is None

    def test_invalid_config_entry_is_ignored(self, radar_ar, mock_logger):
        nb = radar_ar.NeverBlock(mock_logger, {"global": {"never_block": ["nonsense", "10.1.0.0/16"]}}, use_env=False)
        assert nb.contains("10.1.2.3") and not nb.contains("10.2.0.1")


class TestScanningXff:
    @pytest.mark.parametrize("proxies,data,expected", [
        ([], {"src_ip": "198.51.100.1", "http": {"xff": "10.0.0.1"}}, "198.51.100.1"),
        (["198.51.100.0/24"], {"src_ip": "198.51.100.1", "http": {"xff": "203.0.113.9"}}, "203.0.113.9"),
        (["198.51.100.0/24"], {"src_ip": "198.51.100.1", "http": {"xff": "10.0.0.1, 203.0.113.9"}}, "203.0.113.9"),
        (["198.51.100.0/24"], {"src_ip": "198.51.100.1", "http": {"xff": "203.0.113.9, 198.51.100.2"}}, "203.0.113.9"),
        (["198.51.100.0/24"], {"src_ip": "192.0.2.50", "http": {"xff": "10.0.0.1"}}, "192.0.2.50"),
        (["198.51.100.0/24"], {"src_ip": "198.51.100.1", "http": {"xff": "garbage"}}, "198.51.100.1"),
    ])
    def test_xff_only_from_trusted_proxy(self, radar_ar, mock_logger, proxies, data, expected):
        strat = radar_ar.ScanningDetection(mock_logger, Mock())
        scenario = {"alert": {"data": data}, "config": {"trusted_proxies": proxies}}
        assert strat.resolve_target_ip(scenario, {}) == expected


class TestAdAlertOrigin:

    @pytest.mark.parametrize("agent,location,ok", [
        ("ad-webhook", "/var/log/ad_alerts.log", True),
        ("ad-webhook", "(ad-webhook) any->/var/log/ad_alerts.log", True),
        ("db01", "/var/log/auth.log", False),
        ("db01", "/var/log/ad_alerts.log", False),
        ("ad-webhook", "/var/log/syslog", False),
        ("ad-webhook", "/tmp/var/log/ad_alerts.log.x", False),
        ("", "", False),
    ])
    def test_verify(self, radar_ar, mock_logger, monkeypatch, agent, location, ok):
        monkeypatch.delenv("WEBHOOK_AGENT_NAME", raising=False)
        alert = {"agent": {"name": agent}, "location": location}
        assert radar_ar.AdAlertOrigin.verify(alert, mock_logger) is ok

    def test_agent_name_is_configurable(self, radar_ar, mock_logger, monkeypatch):
        monkeypatch.setenv("WEBHOOK_AGENT_NAME", "hook2")
        alert = {"agent": {"name": "hook2"}, "location": "/var/log/ad_alerts.log"}
        assert radar_ar.AdAlertOrigin.verify(alert, mock_logger)


class TestLogVolumeWindowClamp:
    def _window(self, radar_ar, mock_logger, ps, pe, ts="2026-09-24T12:00:00+00:00", delta=10):
        strat = radar_ar.LogVolume(mock_logger, Mock())
        scenario = {"alert": {"timestamp": ts, "data": {"period_start": ps, "period_end": pe}},
                    "config": {"delta_ad_minutes": delta}, "detection": "ad"}
        return strat.resolve_time_window(scenario)

    def test_normal_period_is_kept(self, radar_ar, mock_logger):
        s, e = self._window(radar_ar, mock_logger, "2026-09-24T11:50:00Z", "2026-09-24T11:59:00Z")
        assert (s.minute, e.minute) == (50, 59)

    def test_long_period_is_capped_at_delta(self, radar_ar, mock_logger):
        s, e = self._window(radar_ar, mock_logger, "2026-09-01T00:00:00Z", "2026-09-24T11:59:00Z")
        assert e - s == radar_ar.timedelta(minutes=10)

    def test_future_end_is_clamped_to_alert_time(self, radar_ar, mock_logger):
        s, e = self._window(radar_ar, mock_logger, "2026-09-24T11:55:00Z", "2027-01-01T00:00:00Z")
        assert e.isoformat() == "2026-09-24T12:00:00+00:00"

    def test_inverted_period_falls_back(self, radar_ar, mock_logger):
        s, e = self._window(radar_ar, mock_logger, "2026-09-24T11:59:00Z", "2026-09-24T11:00:00Z")
        assert e.isoformat() == "2026-09-24T12:00:00+00:00" and e - s == radar_ar.timedelta(minutes=10)


def test_rule_100300_is_restricted_to_webhook_log():
    import xml.etree.ElementTree as ET
    root = Path(__file__).resolve().parents[2]
    text = next((root / "scenarios" / "rules" / "log_volume").glob("*.xml")).read_text()
    tree = ET.fromstring("<r>" + text + "</r>")
    rule = next(r for r in tree.iter("rule") if r.get("id") == "100300")
    assert rule.findtext("location") == "/var/log/ad_alerts.log$"


def test_ad_child_rules_reachable_from_every_ad_catch_all():
    """Wazuh stops at the first matching top-level rule, so with log_volume and
    linux_resource_utilization both deployed only one opensearch_ad catch-all
    fires. Each AD trigger rule must hang off all of them, not one by if_sid."""
    import xml.etree.ElementTree as ET
    rules_dir = Path(__file__).resolve().parents[2] / "scenarios" / "rules"
    rules = []
    for scenario in ("log_volume", "suspicious_login", "linux_resource_utilization"):
        for f in (rules_dir / scenario).glob("*.xml"):
            rules += list(ET.fromstring("<r>" + f.read_text() + "</r>").iter("rule"))

    def groups(rule):
        return {g.strip() for g in (rule.findtext("group") or "").split(",") if g.strip()}

    catch_alls = [r for r in rules if r.findtext("decoded_as") == "opensearch_ad" and r.find("if_sid") is None]
    children = [r for r in rules if r.get("id") in ("100309", "210040", "210041", "100321")]
    assert {r.get("id") for r in catch_alls} == {"100300", "210039", "100320"}
    assert len(children) == 4
    for parent in catch_alls:
        assert "radar_ad_received" in groups(parent)
    for child in children:
        assert child.find("if_sid") is None
        assert child.findtext("if_group") == "radar_ad_received"
        assert "radar_ad_received" not in groups(child)


class TestFusionPrerequisites:
    """Fixes that keep each alert's score and targets about that alert."""

    def _scenario(self, detection, likelihood=0.8):
        return {
            "name": "s", "detection": detection,
            "config": {"w_ad": 0.5, "w_sig": 0.5, "w_cti": 0.0, "signature_likelihood": likelihood,
                       "signature_impact": 1.0, "tiers": {"tier1_min": 0.0, "tier1_max": 0.33, "tier2_max": 0.66}},
            "alert": {"rule": {"id": "1"}},
        }

    def test_ad_alert_gets_no_signature_risk_from_scalar_likelihood(self, risk_engine):
        result = risk_engine.compute(self._scenario("ad"), 0.0, 0.5, 0.5)
        assert result["components"]["signature_risk_S"] == 0.0
        assert result["risk_score"] == pytest.approx(0.125)

    @pytest.mark.parametrize("detection", ["signature", "hybrid"])
    def test_signature_and_hybrid_alerts_keep_signature_risk(self, risk_engine, detection):
        result = risk_engine.compute(self._scenario(detection), 0.0, None, None)
        assert result["components"]["signature_risk_S"] == pytest.approx(0.8)

    def test_shipped_ad_scenarios_score_unchanged(self, risk_engine, radar_ar):
        import yaml
        ar_yaml = Path(radar_ar.__file__).with_name("ar.yaml")
        scenarios = yaml.safe_load(ar_yaml.read_text())["scenarios"]
        for name in ("log_volume", "linux_resource_utilization"):
            cfg = scenarios[name]
            assert cfg["signature_likelihood"] == 0.0, f"{name}: S gating would change its score"
            result = risk_engine.compute({"name": name, "detection": "ad", "config": cfg, "alert": {"rule": {"id": "x"}}},
                                         0.0, 0.8, 0.9)
            assert result["risk_score"] == pytest.approx(cfg["w_ad"] * 0.72)

    def test_hybrid_alert_resolves_anomaly_scores(self, radar_ar, monkeypatch):
        alert = {"id": "1", "timestamp": "2026-11-20T10:00:00.000+0000", "rule": {"id": "100309"},
                 "agent": {"id": "010", "name": "ad-webhook"}, "location": "/var/log/ad_alerts.log",
                 "data": {"anomaly_grade": "0.8", "anomaly_confidence": "0.9"}}
        scenario = {"name": "log_volume", "detection": "hybrid", "alert": alert, "matched_by": "rule_id",
                    "config": {"w_ad": 1.0, "w_sig": 0.0, "w_cti": 0.0, "signature_likelihood": 0.0}}
        ar = radar_ar.RadarActiveResponse.__new__(radar_ar.RadarActiveResponse)
        ar.logger = Mock()
        ar.cfg_loader = Mock(load=Mock(return_value={"scenarios": {}}))
        ar.input_handler = Mock(read_alert=Mock(return_value=alert))
        strategy = radar_ar.LogVolume(ar.logger, Mock())
        monkeypatch.setattr(strategy, "collect_context", lambda s: {"iocs": {}, "window": {}, "events": []})
        ar.strategies = Mock(get=Mock(return_value=strategy))
        ar.decipher = Mock(health_check=Mock(return_value=False))
        captured = {}
        ar.fusion = Mock(correlate=Mock(return_value=None))
        ar.risk_engine = Mock(compute=lambda s, t, g, c, fusion=None: captured.update(g=g, c=c) or {"risk_score": 0.0, "tier": 0, "components": {}})
        ar.planner = Mock(plan=Mock(return_value={"mitigations": [], "notify_email": False}))
        ar.executor = Mock(execute=Mock(return_value={}))
        ar.email = Mock()
        monkeypatch.setattr(radar_ar, "ScenarioIdentifier", lambda logger, cfg: Mock(identify=Mock(return_value=scenario)))
        monkeypatch.setattr(radar_ar.AdAlertOrigin, "verify", staticmethod(lambda a, l: True))
        monkeypatch.setattr(radar_ar, "NeverBlock", lambda *a, **k: Mock())
        assert ar.run() == 0
        assert captured == {"g": 0.8, "c": 0.9}

    def test_decipher_username_is_the_alerts_user(self, radar_ar, mock_logger):
        strategy = radar_ar.SuspiciousLogin(mock_logger, Mock())
        scenario = {"alert": {"agent": {"name": "edge"}, "timestamp": "t", "data": {"dstuser": "victim"}}}
        payload = strategy.build_analyze_payload(scenario, {"iocs": {"user": ["admin2", "victim"], "ip": []}})
        assert payload["username"] == "victim"

    def test_decipher_username_falls_back_to_context_users(self, radar_ar, mock_logger):
        strategy = radar_ar.SuspiciousLogin(mock_logger, Mock())
        scenario = {"alert": {"agent": {"name": "edge"}, "timestamp": "t", "data": {}}}
        payload = strategy.build_analyze_payload(scenario, {"iocs": {"user": ["admin2", "victim"], "ip": []}})
        assert payload["username"] == "admin2"



class TestActiveResponsePayload:
    def _run(self, radar_ar, mock_logger, command, target_ip, iocs=None):
        api = Mock()
        api.get_agent_id_by_name.return_value = "002"
        ex = radar_ar.ActionExecutor(mock_logger, api)
        decision = {
            "scenario": {"config": {}, "alert": {"agent": {"id": "002", "name": "web01"},
                                                 "data": {"src_ip": "198.51.100.9", "srcip": "10.0.0.9",
                                                          "dstuser": "bob", "http": {"xff": "10.0.0.8"}}}},
            "context": {"iocs": iocs or {}, "effective_agent": "web01"},
            "target_ip": target_ip,
        }
        ex._execute_mitigation(decision, command)
        return api.send_active_response.call_args

    def test_firewall_drop_receives_only_the_checked_ip(self, radar_ar, mock_logger):
        call = self._run(radar_ar, mock_logger, "firewall-drop", "203.0.113.7")
        agent_id, command, args, alert_data = call.args
        assert (agent_id, command, args) == ("002", "!firewall-drop", ["203.0.113.7"])
        assert alert_data == {"srcip": "203.0.113.7"}

    def test_other_commands_receive_no_alert_data(self, radar_ar, mock_logger):
        call = self._run(radar_ar, mock_logger, "lock_user_linux.sh", "", {"user": ["bob"]})
        assert call.args[2] == ["bob"] and call.args[3] == {}

    def test_payload_shape(self, radar_ar, mock_logger):
        client = radar_ar.WazuhApiClient.__new__(radar_ar.WazuhApiClient)
        client.base_url, client.verify_ssl, client.timeout = "https://m:55000", False, 5
        client.logger = mock_logger
        client._authenticate = lambda: "tok"
        client._requests = Mock()
        client._requests.put.return_value.json.return_value = {}
        client.send_active_response("002", "!firewall-drop", ["203.0.113.7"], {"srcip": "203.0.113.7"})
        body = json.loads(client._requests.put.call_args.kwargs["data"])
        assert body == {"command": "!firewall-drop", "arguments": ["203.0.113.7"],
                        "alert": {"data": {"srcip": "203.0.113.7"}}}


class TestUnsupportedMitigation:
    """An action radar_ar.py cannot target is refused clearly, never sent."""

    @staticmethod
    def _decision():
        return {
            "decision_id": "d1",
            "risk": {"tier": 3},
            "target_ip": "203.0.113.7",
            "scenario": {"config": {}, "alert": {"rule": {"id": "210020"}, "data": {"dstuser": "bob"},
                                                 "agent": {"id": "002", "name": "web01"}}},
            "context": {"iocs": {"user": ["bob"]}, "effective_agent": "web01"},
        }

    def test_supported_set(self, radar_ar):
        assert radar_ar.SUPPORTED_MITIGATIONS == {"firewall-drop", "lock_user_linux.sh", "terminate_service.sh"}

    @pytest.mark.parametrize("command", ["lock_user_linux", "terminate_service", "custom.sh", ""])
    def test_unsupported_command_is_not_sent(self, radar_ar, mock_logger, command):
        api = Mock()
        api.get_agent_id_by_name.return_value = "002"
        ex = radar_ar.ActionExecutor(mock_logger, api)
        assert ex._execute_mitigation(self._decision(), command) == []
        api.send_active_response.assert_not_called()
        assert ex.last_refusal == "unsupported_mitigation"
        assert any("unsupported command" in str(c.args[1]) for c in mock_logger.log.call_args_list)

    def test_unsupported_command_is_audited_as_declined(self, radar_ar, mock_logger):
        api = Mock()
        api.get_agent_id_by_name.return_value = "002"
        audit = Mock()
        ex = radar_ar.ActionExecutor(mock_logger, api)
        ex.audit, ex.guard = audit, None
        ex.execute(self._decision(), {"mitigations": ["lock_user_linux"]})
        api.send_active_response.assert_not_called()
        kwargs = audit.write.call_args.kwargs
        assert kwargs["action"] == "lock_user_linux"
        assert kwargs["result"] == radar_ar.AuditLog.RESULT_DECLINED
        assert kwargs["reason"] == "unsupported_mitigation"

    def test_supported_command_still_sent(self, radar_ar, mock_logger):
        api = Mock()
        api.get_agent_id_by_name.return_value = "002"
        ex = radar_ar.ActionExecutor(mock_logger, api)
        out = ex._execute_mitigation(self._decision(), "lock_user_linux.sh")
        assert len(out) == 1
        assert api.send_active_response.call_args.args[1] == "!lock_user_linux.sh"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

def test_linux_resource_utilization_has_its_own_incident_title(radar_ar, mock_logger):
    client = radar_ar.DecipherClient(mock_logger)
    assert client._incident_title("linux_resource_utilization") == "RADAR: abnormal CPU/memory utilization"

# ---------------------------------------------------------------------------
# Enriched events are re-ingested on the manager (agent 000). The effective
# agent -- and so the active response target -- must be the agent the login or
# web request really came from.
# ---------------------------------------------------------------------------

MANAGER = {"id": "000", "name": "wazuh.manager"}


def _enriched_alert(agent=MANAGER, origin_id="002", origin_name="web01", decoded=True, full_log=None):
    data = {"srcip": "203.0.113.7", "dstuser": "bob", "radar_country": "RU"}
    if decoded:
        data.update(radar_origin_agent_id=origin_id, radar_origin_agent_name=origin_name)
    if full_log is None:
        full_log = ("Nov 27 10:00:00 web01 sshd[1]: Accepted password for bob from 203.0.113.7 port 22 ssh2 "
                    "RADAR outcome='success' asn='1' asn_placeholder_flag='false' country='RU' region='' city='' "
                    "geo_velocity_kmh='0.000' country_change_i='0' asn_novelty_i='0' "
                    f"origin_agent_id='{origin_id}' origin_agent_name='{origin_name}'")
    return {"agent": dict(agent), "timestamp": "2026-11-27T10:00:00.000+0000", "full_log": full_log, "data": data,
            "rule": {"id": "100900", "level": 10}}


class TestOriginAgent:
    def test_real_agent_alert_is_returned_untouched(self, radar_ar):
        alert = _enriched_alert(agent={"id": "005", "name": "db01"})
        assert radar_ar.origin_agent(alert) == ("005", "db01")

    def test_manager_alert_uses_decoded_fields(self, radar_ar):
        assert radar_ar.origin_agent(_enriched_alert()) == ("002", "web01")

    def test_manager_alert_falls_back_to_full_log_tail(self, radar_ar):
        assert radar_ar.origin_agent(_enriched_alert(decoded=False)) == ("002", "web01")

    def test_web_style_tail_in_full_log(self, radar_ar):
        log = '1.2.3.4 - - [x] "GET / HTTP/1.1" 200 1 RADAR country="FR" region="" city="" lat="" lon="" origin_agent_id="003" origin_agent_name="web02"'
        assert radar_ar.origin_agent(_enriched_alert(decoded=False, full_log=log)) == ("003", "web02")

    def test_manager_event_without_origin_stays_the_manager(self, radar_ar):
        alert = _enriched_alert(decoded=False, full_log="Nov 27 sshd[1]: Accepted password for bob from 1.1.1.1 port 22 ssh2")
        assert radar_ar.origin_agent(alert) == ("000", "wazuh.manager")

    def test_origin_tag_is_ignored_on_alerts_from_real_agents(self, radar_ar):
        """A compromised agent cannot redirect actions by forging the tag in its own log."""
        alert = _enriched_alert(agent={"id": "005", "name": "db01"})
        assert radar_ar.origin_agent(alert) == ("005", "db01")

    def test_forged_tag_in_the_middle_of_the_log_is_ignored(self, radar_ar):
        log = ("sshd[1]: Failed password for invalid user x origin_agent_id='001' origin_agent_name='victim' from 1.1.1.1 port 22 ssh2 "
               "RADAR outcome='failure' origin_agent_id='002' origin_agent_name='web01'")
        assert radar_ar.origin_agent(_enriched_alert(decoded=False, full_log=log)) == ("002", "web01")

    @pytest.mark.parametrize("bad", ["we b", "web01;rm", "-lead", "", "a'b"])
    def test_invalid_origin_name_is_rejected(self, radar_ar, bad):
        alert = _enriched_alert(origin_name=bad, decoded=True, full_log="x")
        assert radar_ar.origin_agent(alert) == ("000", "wazuh.manager")

    def test_invalid_origin_id_is_dropped_but_name_kept(self, radar_ar):
        assert radar_ar.origin_agent(_enriched_alert(origin_id="0x2")) == ("", "web01")

    def test_alert_without_agent(self, radar_ar):
        assert radar_ar.origin_agent({}) == ("", "")


class TestEffectiveAgentForEnrichedAlerts:
    @pytest.mark.parametrize("cls", ["GeoipDetection", "SuspiciousLogin"])
    def test_signature_alert_effective_agent_is_the_origin(self, radar_ar, cls):
        strategy = getattr(radar_ar, cls)(Mock(), Mock())
        s = {"name": "x", "detection": "signature", "config": {}, "alert": _enriched_alert()}
        assert strategy.resolve_effective_agent_name(s, []) == "web01"
        assert strategy.resolve_effective_agent_id(s, [], "web01") == "002"

    def test_context_query_targets_the_origin_agent(self, radar_ar):
        os_client = Mock(indices="wazuh-alerts-*")
        os_client.search.return_value = [{"agent": {"id": "002", "name": "web01"}, "data": {"srcip": "203.0.113.7"}}]
        strategy = radar_ar.GeoipDetection(Mock(), os_client)
        s = {"name": "geoip_detection", "detection": "signature", "config": {}, "alert": _enriched_alert()}
        ctx = strategy.collect_context(s)
        query = os_client.search.call_args.args[1]
        assert {"term": {"agent.name": "web01"}} in query["query"]["bool"]["filter"]
        assert ctx["effective_agent"] == "web01" and ctx["effective_agent_id"] == "002"

    def test_alert_from_a_real_agent_is_unchanged(self, radar_ar):
        strategy = radar_ar.GeoipDetection(Mock(), Mock())
        s = {"name": "x", "detection": "signature", "config": {}, "alert": _enriched_alert(agent={"id": "005", "name": "db01"})}
        assert strategy.resolve_effective_agent_name(s, []) == "db01"
        assert strategy.resolve_effective_agent_id(s, [], "db01") == "005"

    def test_event_that_really_is_on_the_manager_targets_the_manager(self, radar_ar):
        strategy = radar_ar.GeoipDetection(Mock(), Mock())
        alert = _enriched_alert(origin_id="000", origin_name="wazuh.manager")
        s = {"name": "x", "detection": "signature", "config": {}, "alert": alert}
        assert strategy.resolve_effective_agent_name(s, []) == "wazuh.manager"
        assert strategy.resolve_effective_agent_id(s, [], "wazuh.manager") == "000"

    def test_ad_effective_agent_attributes_enriched_copies_to_their_origin(self, radar_ar):
        """Enriched re-alerts (agent 000) must not make the manager the busiest agent."""
        strategy = radar_ar.SuspiciousLogin(Mock(), Mock())
        enriched = {"agent": dict(MANAGER), "data": {"radar_origin_agent_id": "002", "radar_origin_agent_name": "web01"}}
        events = [enriched, enriched, {"agent": {"id": "002", "name": "web01"}}, {"agent": {"id": "005", "name": "db01"}}]
        s = {"name": "suspicious_login", "detection": "ad", "config": {},
             "alert": {"agent": {"id": "010", "name": "ad-webhook"}, "data": {"entity_keyword": "bob"}}}
        assert strategy.resolve_effective_agent_name(s, events) == "web01"
        assert strategy.resolve_effective_agent_id(s, events, "web01") == "002"

    def test_analyze_payload_target_host_is_the_origin(self, radar_ar):
        for cls in ("GeoipDetection", "SuspiciousLogin"):
            strategy = getattr(radar_ar, cls)(Mock(), Mock())
            s = {"name": "x", "detection": "signature", "config": {}, "alert": _enriched_alert()}
            payload = strategy.build_analyze_payload(s, {"iocs": {}, "effective_agent": ""})
            assert payload["target_host"] == "web01"

    def test_ioc_agent_is_the_origin_not_the_manager(self, radar_ar):
        iocs = radar_ar.IOCExtractor().extract(_enriched_alert(), [])
        assert iocs["agent"] == ["web01"]


class TestMitigationTargetsOriginAgent:
    def _decision(self, context, alert=None):
        return {"scenario": {"config": {}, "alert": alert or _enriched_alert()},
                "context": {"iocs": {"user": ["bob"]}, **context}, "target_ip": "203.0.113.7"}

    def test_active_response_goes_to_the_origin_agent_id(self, radar_ar, mock_logger):
        api = Mock()
        ex = radar_ar.ActionExecutor(mock_logger, api)
        ex._execute_mitigation(self._decision({"effective_agent": "web01", "effective_agent_id": "002"}), "firewall-drop")
        assert api.send_active_response.call_args.args[0] == "002"
        api.get_agent_id_by_name.assert_not_called()

    def test_name_lookup_is_used_when_the_id_is_unknown(self, radar_ar, mock_logger):
        api = Mock()
        api.get_agent_id_by_name.return_value = "002"
        ex = radar_ar.ActionExecutor(mock_logger, api)
        ex._execute_mitigation(self._decision({"effective_agent": "web01"}), "firewall-drop")
        assert api.send_active_response.call_args.args[0] == "002"

    def test_never_falls_back_to_the_manager(self, radar_ar, mock_logger):
        api = Mock()
        api.get_agent_id_by_name.side_effect = RuntimeError("api down")
        ex = radar_ar.ActionExecutor(mock_logger, api)
        out = ex._execute_mitigation(self._decision({"effective_agent": "web01"}), "firewall-drop")
        assert out == []
        api.send_active_response.assert_not_called()

    def test_falls_back_to_alert_agent_when_it_is_the_effective_agent(self, radar_ar, mock_logger):
        api = Mock()
        api.get_agent_id_by_name.return_value = None
        alert = _enriched_alert(agent={"id": "002", "name": "web01"})
        ex = radar_ar.ActionExecutor(mock_logger, api)
        ex._execute_mitigation(self._decision({"effective_agent": "web01"}, alert), "firewall-drop")
        assert api.send_active_response.call_args.args[0] == "002"


class TestGetAgentIdByName:
    def _client(self, radar_ar, items, mock_logger):
        client = radar_ar.WazuhApiClient.__new__(radar_ar.WazuhApiClient)
        client.base_url, client.verify_ssl, client.timeout = "https://m:55000", False, 5
        client.logger = mock_logger
        client._authenticate = lambda: "tok"
        client._requests = Mock()
        client._requests.get.return_value.json.return_value = {"data": {"affected_items": items}}
        return client

    def test_exact_name_wins_over_substring_hits(self, radar_ar, mock_logger):
        items = [{"id": "011", "name": "web011"}, {"id": "002", "name": "web01"}]
        assert self._client(radar_ar, items, mock_logger).get_agent_id_by_name("web01") == "002"

    def test_no_exact_match_means_no_agent(self, radar_ar, mock_logger):
        assert self._client(radar_ar, [{"id": "011", "name": "web011"}], mock_logger).get_agent_id_by_name("web01") is None
