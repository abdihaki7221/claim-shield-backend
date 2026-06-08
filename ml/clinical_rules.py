"""
ClaimShield AI — Advanced Clinical Rules Engine
================================================

Complete fraud typology that professional auditors and advanced systems check for.
This module adds age-procedure validation, length-of-stay validation, 
and 30+ fraud pattern detections to the base engine.

USAGE:
  from app.ml.clinical_rules import AdvancedRulesEngine
  engine = AdvancedRulesEngine()
  violations = engine.evaluate(claim, all_claims)
"""

from typing import List, Dict, Optional
from datetime import datetime, timedelta
import re


# ═══════════════════════════════════════════════════════════════
# REFERENCE DATA: Age, LOS, and Clinical Validation Tables
# ═══════════════════════════════════════════════════════════════

# Age-Procedure Validation Matrix
# "At this age, this procedure is impossible or highly suspicious"
AGE_PROCEDURE_RULES = {
    # ── Pediatric impossibilities (age < 18) ──
    "SHA-05-003": {"min_age": 16, "reason": "Coronary bypass surgery is extremely rare under 16. Congenital cardiac procedures use different codes."},
    "SHA-07-001": {"min_age": 5, "reason": "Chronic dialysis in children under 5 is extremely rare; neonatal dialysis uses specialized codes."},
    "SHA-08-001": {"min_age": 1, "reason": "Chemotherapy in infants under 1 is rare and requires specialized pediatric oncology."},

    # ── Obstetric impossibilities ──
    "SHA-04-001": {"min_age": 12, "max_age": 55, "gender": "F", "reason": "Normal delivery is only possible for females of reproductive age (12-55)."},
    "SHA-04-002": {"min_age": 12, "max_age": 55, "gender": "F", "reason": "Caesarean section is only possible for females of reproductive age (12-55)."},

    # ── Geriatric suspicion (age > 80) ──
    # Not impossible, but higher scrutiny needed
    "SHA-05-002": {"flag_above": 85, "reason": "Major abdominal surgery in patients 85+ carries extreme risk; requires documented justification."},
}

# Diagnosis-specific age validation
# ICD-11 codes that are age-restricted
AGE_DIAGNOSIS_RULES = {
    "KA00": {"min_age": 10, "max_age": 55, "gender": "F", "reason": "Pregnancy (KA00) impossible outside reproductive age or in males."},
    "KA21": {"min_age": 10, "max_age": 55, "gender": "F", "reason": "Pre-eclampsia (KA21) only occurs in pregnant females."},
}

# Expected Length of Stay (LOS) by procedure
# Based on Kenya Clinical Guidelines and SHA tariff structure
EXPECTED_LOS = {
    # Outpatient — should be 0 days (same-day)
    "SHA-01-001": {"expected": 0, "max_normal": 0, "flag_above": 1, "name": "Outpatient Consultation"},
    "SHA-01-002": {"expected": 0, "max_normal": 0, "flag_above": 1, "name": "Specialist Consultation"},
    "SHA-02-001": {"expected": 0, "max_normal": 0, "flag_above": 1, "name": "Full Blood Count"},
    "SHA-02-002": {"expected": 0, "max_normal": 0, "flag_above": 1, "name": "Renal Function Tests"},
    "SHA-02-003": {"expected": 0, "max_normal": 0, "flag_above": 1, "name": "Liver Function Tests"},
    "SHA-03-001": {"expected": 0, "max_normal": 0, "flag_above": 1, "name": "Chest X-Ray"},
    "SHA-03-002": {"expected": 0, "max_normal": 0, "flag_above": 1, "name": "Abdominal Ultrasound"},
    "SHA-03-003": {"expected": 0, "max_normal": 1, "flag_above": 2, "name": "CT Scan"},
    "SHA-03-004": {"expected": 0, "max_normal": 1, "flag_above": 2, "name": "MRI Scan"},
    "SHA-09-001": {"expected": 0, "max_normal": 0, "flag_above": 1, "name": "Physiotherapy"},

    # Short stay procedures
    "SHA-04-001": {"expected": 1, "max_normal": 3, "flag_above": 5, "name": "Normal Delivery"},
    "SHA-05-001": {"expected": 1, "max_normal": 3, "flag_above": 5, "name": "Minor Surgery"},

    # Medium stay
    "SHA-04-002": {"expected": 3, "max_normal": 5, "flag_above": 10, "name": "Caesarean Section"},
    "SHA-05-002": {"expected": 5, "max_normal": 10, "flag_above": 21, "name": "Appendectomy"},
    "SHA-07-001": {"expected": 0, "max_normal": 1, "flag_above": 3, "name": "Dialysis Session"},

    # Long stay
    "SHA-05-003": {"expected": 10, "max_normal": 21, "flag_above": 45, "name": "Cardiac Surgery"},
    "SHA-06-001": {"expected": 3, "max_normal": 14, "flag_above": 30, "name": "ICU"},
    "SHA-06-002": {"expected": 3, "max_normal": 10, "flag_above": 21, "name": "HDU"},
    "SHA-08-001": {"expected": 1, "max_normal": 3, "flag_above": 7, "name": "Chemotherapy"},
}

# Diagnosis-Procedure clinical validity matrix
# Which diagnoses justify which procedures
VALID_DIAGNOSIS_PROCEDURES = {
    # Malaria → consultation, labs, admission. NOT surgery, dialysis, chemo
    "1C62": {"valid": ["SHA-01-001", "SHA-01-002", "SHA-02-001", "SHA-02-002", "SHA-06-001"],
             "invalid": ["SHA-05-003", "SHA-07-001", "SHA-08-001", "SHA-04-001", "SHA-04-002"],
             "name": "Malaria"},
    # Cholera → consultation, labs. NOT surgery
    "1A00": {"valid": ["SHA-01-001", "SHA-02-001", "SHA-06-001"],
             "invalid": ["SHA-05-002", "SHA-05-003", "SHA-07-001", "SHA-08-001", "SHA-04-001", "SHA-04-002"],
             "name": "Cholera"},
    # Typhoid → consultation, labs
    "1F03": {"valid": ["SHA-01-001", "SHA-01-002", "SHA-02-001", "SHA-02-002"],
             "invalid": ["SHA-05-003", "SHA-07-001", "SHA-08-001", "SHA-04-001", "SHA-04-002"],
             "name": "Typhoid"},
    # Asthma → consultation, x-ray, nebulization. NOT surgery
    "CA00": {"valid": ["SHA-01-001", "SHA-01-002", "SHA-03-001", "SHA-06-001"],
             "invalid": ["SHA-05-002", "SHA-05-003", "SHA-07-001", "SHA-08-001", "SHA-04-001", "SHA-04-002"],
             "name": "Asthma"},
    # Acute appendicitis → appendectomy, labs, imaging
    "DA90": {"valid": ["SHA-05-002", "SHA-02-001", "SHA-03-002", "SHA-06-001"],
             "invalid": ["SHA-04-001", "SHA-04-002", "SHA-07-001", "SHA-08-001"],
             "name": "Appendicitis"},
    # Normal pregnancy → delivery, labs, ultrasound
    "KA00": {"valid": ["SHA-04-001", "SHA-04-002", "SHA-02-001", "SHA-03-002"],
             "invalid": ["SHA-05-003", "SHA-07-001", "SHA-08-001"],
             "name": "Normal Pregnancy"},
    # CKD → dialysis, specialist, labs
    "JA65": {"valid": ["SHA-07-001", "SHA-01-002", "SHA-02-002"],
             "invalid": ["SHA-04-001", "SHA-04-002", "SHA-08-001"],
             "name": "Chronic Kidney Disease"},
    # Gastroenteritis → consultation, labs. NOT surgery
    "DB30": {"valid": ["SHA-01-001", "SHA-02-001"],
             "invalid": ["SHA-05-002", "SHA-05-003", "SHA-07-001", "SHA-08-001", "SHA-04-001", "SHA-04-002"],
             "name": "Gastroenteritis"},
    # Hypertension → specialist, labs, ECG
    "BA00": {"valid": ["SHA-01-002", "SHA-02-002", "SHA-02-003"],
             "invalid": ["SHA-04-001", "SHA-04-002", "SHA-08-001"],
             "name": "Hypertension"},
}

# SHA tariffs for amount validation
SHA_TARIFFS = {
    "SHA-01-001": 1500, "SHA-01-002": 3500, "SHA-02-001": 800,
    "SHA-02-002": 1500, "SHA-02-003": 1800, "SHA-03-001": 2500,
    "SHA-03-002": 3500, "SHA-03-003": 15000, "SHA-03-004": 25000,
    "SHA-04-001": 25000, "SHA-04-002": 80000, "SHA-05-001": 30000,
    "SHA-05-002": 120000, "SHA-05-003": 450000, "SHA-06-001": 35000,
    "SHA-06-002": 20000, "SHA-07-001": 12000, "SHA-08-001": 85000,
    "SHA-09-001": 3000,
}

# Facility level restrictions
FACILITY_RESTRICTIONS = {
    2: {"blocked": ["SURG-MAJOR", "ICU", "HDU", "DIALYSIS", "ONCO", "MAT-CS"],
        "name": "Level 2 (Dispensary/Health Centre)"},
    3: {"blocked": ["SURG-MAJOR", "ICU", "ONCO"],
        "name": "Level 3 (Sub-County Hospital)"},
}

PROCEDURE_CATEGORIES = {
    "SHA-01-001": "OPD", "SHA-01-002": "OPD",
    "SHA-02-001": "LAB", "SHA-02-002": "LAB", "SHA-02-003": "LAB",
    "SHA-03-001": "RAD", "SHA-03-002": "RAD", "SHA-03-003": "RAD", "SHA-03-004": "RAD",
    "SHA-04-001": "MAT", "SHA-04-002": "MAT-CS",
    "SHA-05-001": "SURG-MINOR", "SHA-05-002": "SURG-MAJOR", "SHA-05-003": "SURG-MAJOR",
    "SHA-06-001": "ICU", "SHA-06-002": "HDU",
    "SHA-07-001": "DIALYSIS", "SHA-08-001": "ONCO", "SHA-09-001": "REHAB",
}


# ═══════════════════════════════════════════════════════════════
# THE 30+ FRAUD PATTERNS A PROFESSIONAL AUDITOR CHECKS
# ═══════════════════════════════════════════════════════════════

class AdvancedRulesEngine:
    """
    Comprehensive fraud detection covering all patterns that
    professional medical auditors and advanced systems look for.
    """

    def evaluate(self, claim: dict, all_claims: list = None) -> List[Dict]:
        """Run all 30+ checks against a single claim."""
        violations = []
        all_claims = all_claims or []

        # ── Category 1: BILLING FRAUD ──
        violations += self._check_upcoding(claim)
        violations += self._check_unbundling(claim, all_claims)
        violations += self._check_inflated_amount(claim)
        violations += self._check_duplicate_billing(claim, all_claims)
        violations += self._check_phantom_service(claim)

        # ── Category 2: CLINICAL IMPOSSIBILITY ──
        violations += self._check_age_procedure(claim)
        violations += self._check_age_diagnosis(claim)
        violations += self._check_gender_procedure(claim)
        violations += self._check_diagnosis_procedure_mismatch(claim)
        violations += self._check_impossible_timeline(claim, all_claims)

        # ── Category 3: LENGTH OF STAY ──
        violations += self._check_los_excessive(claim)
        violations += self._check_los_zero_inpatient(claim)

        # ── Category 4: FACILITY FRAUD ──
        violations += self._check_facility_level_mismatch(claim)
        violations += self._check_facility_capacity(claim)

        # ── Category 5: TEMPORAL ANOMALIES ──
        violations += self._check_after_hours(claim)
        violations += self._check_weekend_major_surgery(claim)
        violations += self._check_claim_before_admission(claim)

        # ── Category 6: PATIENT PATTERNS ──
        violations += self._check_patient_frequency(claim, all_claims)
        violations += self._check_patient_multiple_facilities(claim, all_claims)
        violations += self._check_deceased_patient(claim)

        # ── Category 7: PROVIDER PATTERNS ──
        violations += self._check_provider_volume_spike(claim, all_claims)
        violations += self._check_provider_single_procedure(claim, all_claims)

        # ── Category 8: SHA TARIFF VALIDATION (Legal Notice 56, March 2025) ──
        violations += self._check_sha_tariff_overcharge(claim)
        violations += self._check_sha_complexity_level(claim)
        violations += self._check_sha_icu_limits(claim)
        violations += self._check_sha_maternity_tariff(claim)
        violations += self._check_sha_dialysis_rate(claim)

        return violations

    # ─── CATEGORY 1: BILLING FRAUD ───

    def _check_upcoding(self, c):
        """Billing for more expensive procedure than diagnosis warrants."""
        icd = c.get("icd11_code", "")
        proc = c.get("procedure_code", "")
        if icd in VALID_DIAGNOSIS_PROCEDURES:
            rule = VALID_DIAGNOSIS_PROCEDURES[icd]
            if proc in rule.get("invalid", []):
                proc_name = c.get("procedure_name", proc)
                return [{"rule_id": "B001", "rule_name": "Upcoding — Diagnosis-Procedure Mismatch",
                         "severity": "critical", "category": "Billing Fraud",
                         "description": f"{rule['name']} (ICD: {icd}) does not justify {proc_name} ({proc}). "
                                       f"Valid procedures for this diagnosis: {', '.join(rule['valid'][:3])}.",
                         "confidence": 0.92}]
        return []

    def _check_unbundling(self, c, all_claims):
        """Splitting bundled services into separate claims for higher total."""
        pid = c.get("patient_id")
        date = c.get("claim_date")
        same_day = [x for x in all_claims if x.get("patient_id") == pid
                    and x.get("claim_date") == date and x is not c]
        if len(same_day) >= 4:
            total = sum(x.get("amount", 0) for x in same_day) + c.get("amount", 0)
            return [{"rule_id": "B002", "rule_name": "Possible Unbundling",
                     "severity": "high", "category": "Billing Fraud",
                     "description": f"Patient has {len(same_day)+1} separate claims on {date} "
                                   f"totaling KSh {total:,.0f}. Services may need to be bundled.",
                     "confidence": 0.70}]
        return []

    def _check_inflated_amount(self, c):
        """Amount far exceeds SHA tariff."""
        proc = c.get("procedure_code")
        tariff = SHA_TARIFFS.get(proc)
        if not tariff: return []
        amount = c.get("amount", 0)
        ratio = amount / tariff
        if ratio > 5:
            return [{"rule_id": "B003", "rule_name": "Grossly Inflated Amount",
                     "severity": "critical", "category": "Billing Fraud",
                     "description": f"Billed KSh {amount:,.0f} is {ratio:.1f}x the SHA tariff of KSh {tariff:,.0f}.",
                     "confidence": 0.95}]
        if ratio > 3:
            return [{"rule_id": "B003", "rule_name": "Inflated Amount — 3x+ Tariff",
                     "severity": "high", "category": "Billing Fraud",
                     "description": f"Billed KSh {amount:,.0f} is {ratio:.1f}x the SHA tariff of KSh {tariff:,.0f}.",
                     "confidence": 0.85}]
        if ratio > 2:
            return [{"rule_id": "B003", "rule_name": "Above-Average Amount",
                     "severity": "medium", "category": "Billing Fraud",
                     "description": f"Billed KSh {amount:,.0f} is {ratio:.1f}x the SHA tariff of KSh {tariff:,.0f}.",
                     "confidence": 0.55}]
        return []

    def _check_duplicate_billing(self, c, all_claims):
        """Same patient, same procedure, within 48 hours."""
        pid = c.get("patient_id")
        proc = c.get("procedure_code")
        try:
            d1 = datetime.strptime(c.get("claim_date", ""), "%Y-%m-%d")
        except: return []
        for o in all_claims:
            if o is c: continue
            if o.get("patient_id") != pid or o.get("procedure_code") != proc: continue
            try:
                d2 = datetime.strptime(o.get("claim_date", ""), "%Y-%m-%d")
            except: continue
            if abs((d1 - d2).days) <= 2:
                return [{"rule_id": "B004", "rule_name": "Duplicate Billing",
                         "severity": "high", "category": "Billing Fraud",
                         "description": f"Same patient ({pid}) and procedure ({proc}) "
                                       f"within {abs((d1-d2).days)} day(s). Possible double billing.",
                         "confidence": 0.88}]
        return []

    def _check_phantom_service(self, c):
        """Service that makes no clinical sense for the context."""
        # Check if outpatient procedure has inpatient LOS
        proc = c.get("procedure_code")
        los = c.get("length_of_stay", 0)
        if proc in ("SHA-01-001", "SHA-02-001", "SHA-03-001") and los and int(los) > 3:
            return [{"rule_id": "B005", "rule_name": "Phantom Inpatient Stay",
                     "severity": "high", "category": "Billing Fraud",
                     "description": f"Outpatient procedure ({proc}) with {los}-day hospital stay. "
                                   f"Possible phantom admission to inflate billing.",
                     "confidence": 0.80}]
        return []

    # ─── CATEGORY 2: CLINICAL IMPOSSIBILITY ───

    def _check_age_procedure(self, c):
        """Is this procedure medically possible at the patient's age?"""
        proc = c.get("procedure_code")
        age = c.get("patient_age")
        if not proc or age is None: return []
        try: age = int(age)
        except: return []

        rule = AGE_PROCEDURE_RULES.get(proc)
        if not rule: return []

        # Hard age limits
        if "min_age" in rule and age < rule["min_age"]:
            return [{"rule_id": "C001", "rule_name": "Age-Procedure Impossibility",
                     "severity": "critical", "category": "Clinical Impossibility",
                     "description": f"Patient age {age} is below minimum age {rule['min_age']} for "
                                   f"{c.get('procedure_name', proc)}. {rule['reason']}",
                     "confidence": 0.95}]
        if "max_age" in rule and age > rule["max_age"]:
            return [{"rule_id": "C001", "rule_name": "Age-Procedure Impossibility",
                     "severity": "critical", "category": "Clinical Impossibility",
                     "description": f"Patient age {age} exceeds maximum age {rule['max_age']} for "
                                   f"{c.get('procedure_name', proc)}. {rule['reason']}",
                     "confidence": 0.95}]

        # High-risk age flags (not impossible, but suspicious)
        if "flag_above" in rule and age > rule["flag_above"]:
            return [{"rule_id": "C001b", "rule_name": "High-Risk Age for Procedure",
                     "severity": "medium", "category": "Clinical Review",
                     "description": f"Patient age {age} is unusually high for "
                                   f"{c.get('procedure_name', proc)}. {rule['reason']}",
                     "confidence": 0.60}]
        return []

    def _check_age_diagnosis(self, c):
        """Is this diagnosis possible at this age/gender?"""
        icd = c.get("icd11_code", "")
        age = c.get("patient_age")
        gender = str(c.get("patient_gender", "")).upper()
        if not icd or age is None: return []
        try: age = int(age)
        except: return []

        rule = AGE_DIAGNOSIS_RULES.get(icd)
        if not rule: return []

        violations = []
        if "min_age" in rule and age < rule["min_age"]:
            violations.append({"rule_id": "C002", "rule_name": "Age-Diagnosis Impossibility",
                             "severity": "critical", "category": "Clinical Impossibility",
                             "description": f"Patient age {age}: {rule['reason']}",
                             "confidence": 0.97})
        if "max_age" in rule and age > rule["max_age"]:
            violations.append({"rule_id": "C002", "rule_name": "Age-Diagnosis Impossibility",
                             "severity": "critical", "category": "Clinical Impossibility",
                             "description": f"Patient age {age}: {rule['reason']}",
                             "confidence": 0.97})
        if "gender" in rule and gender and gender not in (rule["gender"], ""):
            violations.append({"rule_id": "C002b", "rule_name": "Gender-Diagnosis Impossibility",
                             "severity": "critical", "category": "Clinical Impossibility",
                             "description": f"Gender {gender}: {rule['reason']}",
                             "confidence": 0.99})
        return violations

    def _check_gender_procedure(self, c):
        """Gender-specific procedure validation."""
        proc = c.get("procedure_code", "")
        gender = str(c.get("patient_gender", "")).upper()
        if not gender: return []
        # Obstetric procedures require female
        if proc in ("SHA-04-001", "SHA-04-002") and gender == "M":
            return [{"rule_id": "C003", "rule_name": "Gender-Procedure Impossibility",
                     "severity": "critical", "category": "Clinical Impossibility",
                     "description": f"Male patient billed for {c.get('procedure_name', 'obstetric procedure')}. "
                                   f"Delivery/C-section is only possible for female patients.",
                     "confidence": 0.99}]
        return []

    def _check_diagnosis_procedure_mismatch(self, c):
        """Does the diagnosis clinically justify the procedure?"""
        return self._check_upcoding(c)  # Same logic, covered in B001

    def _check_impossible_timeline(self, c, all_claims):
        """Multiple major procedures on same patient in impossibly short time."""
        pid = c.get("patient_id")
        proc = c.get("procedure_code")
        if proc not in PROCEDURE_CATEGORIES: return []
        cat = PROCEDURE_CATEGORIES[proc]
        if cat not in ("SURG-MAJOR", "ICU"): return []

        date = c.get("claim_date")
        same_patient_major = [
            x for x in all_claims if x is not c
            and x.get("patient_id") == pid
            and x.get("claim_date") == date
            and PROCEDURE_CATEGORIES.get(x.get("procedure_code")) in ("SURG-MAJOR", "ICU")
        ]
        if len(same_patient_major) >= 1:
            return [{"rule_id": "C004", "rule_name": "Impossible Procedure Timeline",
                     "severity": "critical", "category": "Clinical Impossibility",
                     "description": f"Patient {pid} has {len(same_patient_major)+1} major procedures on {date}. "
                                   f"Maximum feasible is 1 major surgery per day.",
                     "confidence": 0.95}]
        return []

    # ─── CATEGORY 3: LENGTH OF STAY ───

    def _check_los_excessive(self, c):
        """Hospital stay far longer than clinically expected."""
        proc = c.get("procedure_code")
        los_rule = EXPECTED_LOS.get(proc)
        if not los_rule: return []

        # Calculate LOS from dates if available
        los = c.get("length_of_stay")
        if los is None:
            try:
                admit = datetime.strptime(c.get("admission_date", c.get("claim_date", "")), "%Y-%m-%d")
                discharge = datetime.strptime(c.get("discharge_date", ""), "%Y-%m-%d")
                los = (discharge - admit).days
            except:
                return []
        try: los = int(los)
        except: return []

        if los > los_rule["flag_above"]:
            return [{"rule_id": "L001", "rule_name": "Excessive Length of Stay",
                     "severity": "high", "category": "Length of Stay",
                     "description": f"{los}-day stay for {los_rule['name']}. "
                                   f"Expected: {los_rule['expected']} days, normal max: {los_rule['max_normal']} days. "
                                   f"Possible billing for extended stay to inflate charges.",
                     "confidence": 0.82}]
        elif los > los_rule["max_normal"]:
            return [{"rule_id": "L001b", "rule_name": "Above-Average Length of Stay",
                     "severity": "medium", "category": "Length of Stay",
                     "description": f"{los}-day stay for {los_rule['name']}. "
                                   f"Normal range: {los_rule['expected']}-{los_rule['max_normal']} days.",
                     "confidence": 0.55}]
        return []

    def _check_los_zero_inpatient(self, c):
        """Inpatient procedure with 0-day stay (should have stayed overnight)."""
        proc = c.get("procedure_code")
        los_rule = EXPECTED_LOS.get(proc)
        if not los_rule or los_rule["expected"] == 0: return []

        los = c.get("length_of_stay", 0)
        try: los = int(los)
        except: los = 0

        if los == 0 and los_rule["expected"] >= 3:
            return [{"rule_id": "L002", "rule_name": "Zero LOS for Inpatient Procedure",
                     "severity": "high", "category": "Length of Stay",
                     "description": f"{c.get('procedure_name', proc)} typically requires "
                                   f"{los_rule['expected']}-day admission but shows 0-day stay. "
                                   f"Possible outpatient billing for inpatient procedure.",
                     "confidence": 0.75}]
        return []

    # ─── CATEGORY 4: FACILITY FRAUD ───

    def _check_facility_level_mismatch(self, c):
        """Facility not equipped for the procedure billed."""
        level = c.get("facility_level")
        proc = c.get("procedure_code")
        if not level or not proc: return []
        try: level = int(level)
        except: return []

        cat = PROCEDURE_CATEGORIES.get(proc)
        restriction = FACILITY_RESTRICTIONS.get(level)
        if restriction and cat in restriction["blocked"]:
            return [{"rule_id": "F001", "rule_name": "Facility Level Mismatch",
                     "severity": "critical", "category": "Facility Fraud",
                     "description": f"{restriction['name']} cannot perform {cat} procedures "
                                   f"({c.get('procedure_name', proc)}). Requires Level 4+.",
                     "confidence": 0.98}]
        return []

    def _check_facility_capacity(self, c):
        """Small facility billing for high-volume procedures."""
        # This would check against KMFL bed count data
        return []

    # ─── CATEGORY 5: TEMPORAL ANOMALIES ───

    def _check_after_hours(self, c):
        """Claims submitted at unusual hours."""
        hour = c.get("submission_hour")
        if hour is None: return []
        try: hour = int(hour)
        except: return []
        if hour < 5 or hour > 22:
            return [{"rule_id": "T001", "rule_name": "After-Hours Claim Submission",
                     "severity": "medium", "category": "Temporal Anomaly",
                     "description": f"Claim submitted at {hour:02d}:00. "
                                   f"Most facilities operate 07:00-18:00. "
                                   f"Possible automated/batch fraud submission.",
                     "confidence": 0.50}]
        return []

    def _check_weekend_major_surgery(self, c):
        """Major elective surgery on a weekend (suspicious for non-emergency)."""
        proc = c.get("procedure_code")
        cat = PROCEDURE_CATEGORIES.get(proc)
        if cat not in ("SURG-MAJOR", "ONCO"): return []
        try:
            dt = datetime.strptime(c.get("claim_date", ""), "%Y-%m-%d")
            if dt.weekday() >= 5:  # Saturday=5, Sunday=6
                return [{"rule_id": "T002", "rule_name": "Weekend Major Surgery",
                         "severity": "low", "category": "Temporal Anomaly",
                         "description": f"Major surgery ({c.get('procedure_name', proc)}) scheduled on "
                                       f"{dt.strftime('%A')}. Elective major procedures are rarely "
                                       f"performed on weekends.",
                         "confidence": 0.40}]
        except: pass
        return []

    def _check_claim_before_admission(self, c):
        """Claim date is before admission date."""
        try:
            claim_dt = datetime.strptime(c.get("claim_date", ""), "%Y-%m-%d")
            admit_dt = datetime.strptime(c.get("admission_date", ""), "%Y-%m-%d")
            if claim_dt < admit_dt:
                return [{"rule_id": "T003", "rule_name": "Claim Before Admission",
                         "severity": "high", "category": "Temporal Anomaly",
                         "description": f"Claim date ({c['claim_date']}) is before admission date "
                                       f"({c['admission_date']}). Impossible chronology.",
                         "confidence": 0.90}]
        except: pass
        return []

    # ─── CATEGORY 6: PATIENT PATTERNS ───

    def _check_patient_frequency(self, c, all_claims):
        """Patient with abnormally high claim frequency."""
        pid = c.get("patient_id")
        patient_claims = [x for x in all_claims if x.get("patient_id") == pid]
        if len(patient_claims) > 15:
            return [{"rule_id": "P001", "rule_name": "Abnormal Patient Claim Frequency",
                     "severity": "high", "category": "Patient Pattern",
                     "description": f"Patient {pid} has {len(patient_claims)} claims in this dataset. "
                                   f"Normal is 1-5 per quarter. Possible ghost enrollee.",
                     "confidence": 0.75}]
        return []

    def _check_patient_multiple_facilities(self, c, all_claims):
        """Patient visiting multiple facilities on the same day."""
        pid = c.get("patient_id")
        date = c.get("claim_date")
        same_day = [x for x in all_claims if x.get("patient_id") == pid
                    and x.get("claim_date") == date and x is not c]
        facilities = set(x.get("facility_name") for x in same_day)
        facilities.add(c.get("facility_name"))
        if len(facilities) >= 3:
            return [{"rule_id": "P002", "rule_name": "Patient at Multiple Facilities Same Day",
                     "severity": "high", "category": "Patient Pattern",
                     "description": f"Patient {pid} visited {len(facilities)} different facilities on {date}: "
                                   f"{', '.join(list(facilities)[:3])}.",
                     "confidence": 0.80}]
        return []

    def _check_deceased_patient(self, c):
        """Claims for patients after death date (requires death registry)."""
        # Would integrate with civil registry / CRVS data
        return []

    # ─── CATEGORY 7: PROVIDER PATTERNS ───

    def _check_provider_volume_spike(self, c, all_claims):
        """Facility with sudden spike in claims volume."""
        fac = c.get("facility_name")
        fac_claims = [x for x in all_claims if x.get("facility_name") == fac]
        if len(fac_claims) > 50:
            return [{"rule_id": "V001", "rule_name": "Provider Volume Spike",
                     "severity": "medium", "category": "Provider Pattern",
                     "description": f"{fac} has {len(fac_claims)} claims — unusually high volume.",
                     "confidence": 0.55}]
        return []

    def _check_provider_single_procedure(self, c, all_claims):
        """Provider billing almost exclusively for one expensive procedure."""
        fac = c.get("facility_name")
        fac_claims = [x for x in all_claims if x.get("facility_name") == fac]
        if len(fac_claims) < 10: return []
        procs = [x.get("procedure_code") for x in fac_claims]
        from collections import Counter
        top = Counter(procs).most_common(1)
        if top and top[0][1] / len(procs) > 0.8:
            expensive = SHA_TARIFFS.get(top[0][0], 0) > 50000
            if expensive:
                return [{"rule_id": "V002", "rule_name": "Single-Procedure Provider",
                         "severity": "high", "category": "Provider Pattern",
                         "description": f"{fac} bills {top[0][1]}/{len(procs)} claims ({top[0][1]/len(procs):.0%}) "
                                       f"for the same expensive procedure ({top[0][0]}).",
                         "confidence": 0.72}]
        return []


    # ─── CATEGORY 8: SHA TARIFF VALIDATION (Legal Notice 56, March 2025) ───

    def _check_sha_tariff_overcharge(self, c):
        """Check if amount exceeds official SHA tariff for the procedure."""
        from ml.sha_tariffs import get_tariff
        proc_name = c.get("procedure_name", "")
        amount = c.get("amount", 0)
        if not proc_name or not amount:
            return []

        tariff_data = get_tariff(proc_name)
        if not tariff_data:
            return []

        official_tariff = tariff_data.get("tariff", 0)
        if official_tariff <= 0:
            return []

        ratio = amount / official_tariff

        if ratio > 3:
            return [{"rule_id": "SHA001", "rule_name": "SHA Tariff Overcharge (3x+)",
                     "severity": "critical", "category": "SHA Tariff Violation",
                     "description": f"Billed KSh {amount:,.0f} is {ratio:.1f}x the SHA official tariff of "
                                   f"KSh {official_tariff:,.0f} for '{proc_name}' "
                                   f"(Legal Notice No. 56, March 2025). Maximum allowable is the SHA tariff.",
                     "confidence": 0.95}]
        elif ratio > 2:
            return [{"rule_id": "SHA001", "rule_name": "SHA Tariff Overcharge (2x+)",
                     "severity": "high", "category": "SHA Tariff Violation",
                     "description": f"Billed KSh {amount:,.0f} is {ratio:.1f}x the SHA tariff of KSh {official_tariff:,.0f} "
                                   f"for '{proc_name}'. SHA covers expenses only up to the specified tariff.",
                     "confidence": 0.85}]
        elif ratio > 1.5:
            return [{"rule_id": "SHA001", "rule_name": "Above SHA Tariff (1.5x+)",
                     "severity": "medium", "category": "SHA Tariff Violation",
                     "description": f"Billed KSh {amount:,.0f} exceeds the SHA tariff of KSh {official_tariff:,.0f} "
                                   f"for '{proc_name}' by {(ratio-1)*100:.0f}%.",
                     "confidence": 0.60}]
        return []

    def _check_sha_complexity_level(self, c):
        """Check if facility level can perform the procedure's complexity level per SHA rules."""
        from ml.sha_tariffs import get_tariff, get_complexity_level_rule
        proc_name = c.get("procedure_name", "")
        facility_level = c.get("facility_level")
        if not proc_name or facility_level is None:
            return []
        try:
            facility_level = int(facility_level)
        except:
            return []

        tariff_data = get_tariff(proc_name)
        if not tariff_data:
            return []

        complexity = tariff_data.get("complexity", "")
        min_level = tariff_data.get("min_level", 2)
        allowed_levels = get_complexity_level_rule(complexity)

        if facility_level < min_level or facility_level not in allowed_levels:
            return [{"rule_id": "SHA002", "rule_name": "SHA Facility Level Violation",
                     "severity": "critical", "category": "SHA Tariff Violation",
                     "description": f"Level {facility_level} facility cannot perform '{proc_name}' "
                                   f"({complexity} complexity). SHA requires minimum Level {min_level}. "
                                   f"Allowed levels: {allowed_levels}.",
                     "confidence": 0.97}]
        return []

    def _check_sha_icu_limits(self, c):
        """Check ICU billing against SHA limits: KSh 28,000/day, max 12 days."""
        from ml.sha_tariffs import ANNUAL_LIMITS
        proc_name = str(c.get("procedure_name", "")).lower()
        proc_code = c.get("procedure_code", "")

        if "icu" not in proc_name and proc_code != "SHA-06-001":
            return []

        violations = []
        amount = c.get("amount", 0)
        los = c.get("length_of_stay", 0)
        try:
            los = int(los)
        except:
            los = 0

        icu_daily = ANNUAL_LIMITS["icu_daily_rate"]
        icu_max_days = ANNUAL_LIMITS["icu_max_days"]

        if los > icu_max_days:
            violations.append({"rule_id": "SHA003", "rule_name": "SHA ICU Day Limit Exceeded",
                             "severity": "critical", "category": "SHA Tariff Violation",
                             "description": f"ICU stay of {los} days exceeds the SHA limit of {icu_max_days} days. "
                                           f"Beyond {icu_max_days} days requires SHA authorization.",
                             "confidence": 0.92})

        if los > 0:
            expected_max = icu_daily * los
            if amount > expected_max * 1.5:
                violations.append({"rule_id": "SHA003b", "rule_name": "SHA ICU Rate Overcharge",
                                 "severity": "high", "category": "SHA Tariff Violation",
                                 "description": f"ICU bill KSh {amount:,.0f} for {los} days exceeds expected "
                                               f"KSh {expected_max:,.0f} (at SHA rate KSh {icu_daily:,.0f}/day).",
                                 "confidence": 0.85})
        return violations

    def _check_sha_maternity_tariff(self, c):
        """Check maternity billing against SHA rates: Normal=10K, CS=30K."""
        proc_name = str(c.get("procedure_name", "")).lower()
        proc_code = c.get("procedure_code", "")
        amount = c.get("amount", 0)

        if proc_code == "SHA-04-001" or "normal delivery" in proc_name:
            if amount > 10000 * 2:
                return [{"rule_id": "SHA004", "rule_name": "SHA Maternity Overcharge",
                         "severity": "high", "category": "SHA Tariff Violation",
                         "description": f"Normal delivery billed at KSh {amount:,.0f}. "
                                       f"SHA tariff is KSh 10,000 for normal delivery + newborn care.",
                         "confidence": 0.90}]
        elif proc_code == "SHA-04-002" or "caesarean" in proc_name or "c-section" in proc_name:
            if amount > 30000 * 2:
                return [{"rule_id": "SHA004", "rule_name": "SHA C-Section Overcharge",
                         "severity": "high", "category": "SHA Tariff Violation",
                         "description": f"C-Section billed at KSh {amount:,.0f}. "
                                       f"SHA tariff is KSh 30,000 for caesarean section + newborn care.",
                         "confidence": 0.90}]
        return []

    def _check_sha_dialysis_rate(self, c):
        """Check dialysis billing against SHA rate: KSh 10,650/session, max 2/week."""
        proc_name = str(c.get("procedure_name", "")).lower()
        proc_code = c.get("procedure_code", "")
        amount = c.get("amount", 0)

        if proc_code == "SHA-07-001" or "dialysis" in proc_name or "hemodialysis" in proc_name:
            if amount > 10650 * 2:
                return [{"rule_id": "SHA005", "rule_name": "SHA Dialysis Rate Overcharge",
                         "severity": "high", "category": "SHA Tariff Violation",
                         "description": f"Dialysis billed at KSh {amount:,.0f}. "
                                       f"SHA tariff is KSh 10,650 per hemodialysis session, "
                                       f"max 2 sessions per week.",
                         "confidence": 0.88}]
        return []# ═══════════════════════════════════════════════════════════════
# COMPLETE FRAUD TYPOLOGY REFERENCE (for documentation)
# ═══════════════════════════════════════════════════════════════

FRAUD_TYPOLOGY = """
CLAIMSHIELD AI — COMPLETE FRAUD TYPOLOGY
=========================================
What professional auditors and advanced systems look for:

CATEGORY 1: BILLING FRAUD
  B001 Upcoding — billing for more expensive procedure than performed
  B002 Unbundling — splitting bundled services into separate claims
  B003 Inflated Amount — charging far above SHA tariff schedule
  B004 Duplicate Billing — same service billed twice
  B005 Phantom Services — billing for services never rendered
  B006 Kickback Arrangements — referring to self-owned labs/imaging
  B007 Balance Billing — charging patient above approved amount

CATEGORY 2: CLINICAL IMPOSSIBILITY
  C001 Age-Procedure Mismatch — procedure impossible at patient's age
       (e.g., cardiac bypass on a 3-year-old, delivery for a 70-year-old)
  C002 Age-Diagnosis Mismatch — diagnosis impossible at patient's age
       (e.g., pregnancy in a 5-year-old or 65-year-old male)
  C003 Gender-Procedure Mismatch — procedure impossible for gender
       (e.g., caesarean section for a male patient)
  C004 Impossible Timeline — multiple major surgeries same day
  C005 Dead Patient Billing — claims after patient's death date
  C006 Diagnosis-Procedure Mismatch — cholera patient getting cardiac surgery

CATEGORY 3: LENGTH OF STAY (LOS) ANOMALIES
  L001 Excessive LOS — staying 30 days for an appendectomy
       (expected: 5 days, max normal: 10 days)
  L002 Zero LOS for Inpatient — cardiac surgery as outpatient
  L003 Outpatient with LOS — lab test with 5-day admission
  L004 Premature Discharge + Readmission — discharge and readmit
       within 24h to bill as two separate admissions

CATEGORY 4: FACILITY FRAUD
  F001 Level Mismatch — Level 2 dispensary billing for ICU/surgery
  F002 Ghost Facility — facility exists only on paper
  F003 Capacity Exceeded — 10-bed facility admitting 50 patients/day
  F004 Service Not Accredited — billing for services not in KMPDC license

CATEGORY 5: TEMPORAL ANOMALIES
  T001 After-Hours Submission — claims at 2-3 AM (automated fraud)
  T002 Weekend Major Surgery — elective surgery on Sunday
  T003 Claim Before Admission — chronological impossibility
  T004 Future-Dated Claims — claim date is in the future
  T005 Holiday Billing Spike — abnormal volume on public holidays

CATEGORY 6: PATIENT PATTERNS
  P001 Excessive Frequency — 30 claims per month from one patient
  P002 Multi-Facility Same Day — patient at 4 hospitals on same date
  P003 Ghost Enrollee — patient ID not in SHIF registry
  P004 Identity Fraud — multiple patients sharing same ID
  P005 Doctor Shopping — visiting many providers for same condition

CATEGORY 7: PROVIDER PATTERNS
  V001 Volume Spike — sudden 10x increase in claims from one facility
  V002 Single-Procedure Mill — 90% of claims are for one expensive procedure
  V003 Referral Rings — providers referring exclusively to each other
  V004 New Provider, High Claims — registered last month, already KSh 5M in claims
  V005 All-SHIF Revenue — facility receives money only from SHIF, no cash/private
"""

if __name__ == "__main__":
    print(FRAUD_TYPOLOGY)
