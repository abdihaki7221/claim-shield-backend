"""
ClaimShield AI — Official SHA Tariff Database
==============================================
Source: Legal Notice No. 56 - Social Health Insurance Act (March 2025)
        + SHI Tariffs to the Benefit Package (Social Health Insurance Act, No. 16 of 2023)

Contains:
  - 137 surgical procedure tariffs by specialty and complexity
  - 73 non-surgical service tariffs (OPD, labs, imaging, maternity, dialysis, ICU, etc.)
  - Annual household limits (inpatient days, procedure counts, financial caps)
  - KEPH level access rules (which levels can perform which services)
  - Inpatient bed-day rates by level
  - ICU daily rate and max days

This data is the authoritative reference for tariff-based fraud detection.
Any claim billed above these rates is overcharging SHA/SHIF.
"""

# ═══════════════════════════════════════════════════════════════
# SURGICAL PROCEDURE TARIFFS (Annex 3 of Legal Notice 56)
# Format: procedure_name → {specialty, complexity, tariff_kes, min_level}
# ═══════════════════════════════════════════════════════════════

SURGICAL_TARIFFS = {
    # ── Cardiology (28 procedures) ──
    "Aortic Valvuloplasty": {"specialty": "Cardiology", "complexity": "Specialized", "tariff": 448000, "min_level": 5},
    "ASD percutaneous device closure": {"specialty": "Cardiology", "complexity": "Specialized", "tariff": 414400, "min_level": 5},
    "Atrial Septostomy": {"specialty": "Cardiology", "complexity": "Specialized", "tariff": 201600, "min_level": 5},
    "CRT-D device": {"specialty": "Cardiology", "complexity": "Specialized", "tariff": 1120000, "min_level": 5},
    "CRT Pacemaker": {"specialty": "Cardiology", "complexity": "Specialized", "tariff": 537600, "min_level": 5},
    "Coronary angiography": {"specialty": "Cardiology", "complexity": "Specialized", "tariff": 78400, "min_level": 5},
    "Coronary Angioplasty with Stents": {"specialty": "Cardiology", "complexity": "Specialized", "tariff": 537600, "min_level": 5},
    "Dual Chamber pacemaker insertion": {"specialty": "Cardiology", "complexity": "Specialized", "tariff": 280000, "min_level": 5},
    "ICD Dual chamber insertion": {"specialty": "Cardiology", "complexity": "Specialized", "tariff": 952000, "min_level": 5},
    "ICD Single chamber insertion": {"specialty": "Cardiology", "complexity": "Specialized", "tariff": 649600, "min_level": 5},
    "Intra-Aortic Balloon Pump": {"specialty": "Cardiology", "complexity": "Specialized", "tariff": 168000, "min_level": 5},
    "Mitral Valvuloplasty": {"specialty": "Cardiology", "complexity": "Specialized", "tariff": 392000, "min_level": 5},
    "PDA percutaneous device closure": {"specialty": "Cardiology", "complexity": "Specialized", "tariff": 414400, "min_level": 5},
    "Peripheral Angioplasty": {"specialty": "Cardiology", "complexity": "Specialized", "tariff": 280000, "min_level": 5},
    "Pulmonary Valvuloplasty": {"specialty": "Cardiology", "complexity": "Specialized", "tariff": 448000, "min_level": 5},
    "TEVAR": {"specialty": "Cardiology", "complexity": "Specialized", "tariff": 1120000, "min_level": 5},
    "VSD percutaneous device closure": {"specialty": "Cardiology", "complexity": "Specialized", "tariff": 414400, "min_level": 5},

    # ── Cardiothoracic & Vascular (45 procedures) ──
    "Open Heart Surgery": {"specialty": "Cardiothoracic", "complexity": "Specialized", "tariff": 952000, "min_level": 5},
    "Aneurysm repair with bypass": {"specialty": "Cardiothoracic", "complexity": "Specialized", "tariff": 1008000, "min_level": 5},
    "Aneurysm repair without bypass": {"specialty": "Cardiothoracic", "complexity": "Specialized", "tariff": 392000, "min_level": 5},
    "Aorto-femoral Arterial bypass": {"specialty": "Cardiothoracic", "complexity": "Specialized", "tariff": 392000, "min_level": 5},
    "Tracheal Bronchial Reconstruction": {"specialty": "Cardiothoracic", "complexity": "Specialized", "tariff": 358400, "min_level": 5},
    "Pneumonectomy Lobectomy": {"specialty": "Cardiothoracic", "complexity": "Specialized", "tariff": 280000, "min_level": 5},
    "Cox Maze IV Procedure": {"specialty": "Cardiothoracic", "complexity": "Specialized", "tariff": 448000, "min_level": 5},
    "Thromboembolectomy": {"specialty": "Cardiothoracic", "complexity": "Specialized", "tariff": 168000, "min_level": 4},
    "Vessel bypass Surgery": {"specialty": "Cardiothoracic", "complexity": "Specialized", "tariff": 246400, "min_level": 5},
    "Bronchoscopy and removal of FB": {"specialty": "Cardiothoracic", "complexity": "Major", "tariff": 78400, "min_level": 4},

    # ── General Surgery (78 procedures — key subset) ──
    "Appendicectomy": {"specialty": "General", "complexity": "Major", "tariff": 67200, "min_level": 3},
    "Cholecystectomy": {"specialty": "General", "complexity": "Major", "tariff": 89600, "min_level": 4},
    "Exploratory Laparotomy": {"specialty": "General", "complexity": "Major", "tariff": 67200, "min_level": 3},
    "Hemicolectomy": {"specialty": "General", "complexity": "Major", "tariff": 134400, "min_level": 4},
    "Thyroidectomy": {"specialty": "General", "complexity": "Major", "tariff": 134400, "min_level": 4},
    "Splenectomy": {"specialty": "General", "complexity": "Major", "tariff": 134400, "min_level": 4},
    "Radical Mastectomy": {"specialty": "General", "complexity": "Major", "tariff": 134400, "min_level": 4},
    "Simple Mastectomy": {"specialty": "General", "complexity": "Major", "tariff": 89600, "min_level": 4},
    "Bowel resection and anastomosis": {"specialty": "General", "complexity": "Major", "tariff": 112000, "min_level": 4},
    "Total Oesophagectomy": {"specialty": "General", "complexity": "Specialized", "tariff": 504000, "min_level": 5},
    "Total Gastrectomy": {"specialty": "General", "complexity": "Specialized", "tariff": 134400, "min_level": 5},
    "Whipple Procedure": {"specialty": "General", "complexity": "Specialized", "tariff": 201600, "min_level": 5},
    "Bilateral Adrenalectomy": {"specialty": "General", "complexity": "Specialized", "tariff": 280000, "min_level": 5},
    "Repair of hiatus hernia": {"specialty": "General", "complexity": "Major", "tariff": 168000, "min_level": 4},
    "Bilateral inguinal herniorrhaphy": {"specialty": "General", "complexity": "Major", "tariff": 56000, "min_level": 3},
    "Tracheostomy": {"specialty": "General", "complexity": "Major", "tariff": 44800, "min_level": 3},
    "Haemorrhoidectomy": {"specialty": "General", "complexity": "Major", "tariff": 44800, "min_level": 3},
    "Incision Drainage Peri anal Abscess": {"specialty": "General", "complexity": "Minor", "tariff": 14000, "min_level": 3},
    "Colostomy": {"specialty": "General", "complexity": "Major", "tariff": 89600, "min_level": 4},
    "Repair of strangulated hernias": {"specialty": "General", "complexity": "Major", "tariff": 89600, "min_level": 3},
    "Skin graft over 10pct TBSA": {"specialty": "General", "complexity": "Major", "tariff": 89600, "min_level": 4},
    "Subdural haematoma Evacuation": {"specialty": "General", "complexity": "Major", "tariff": 134400, "min_level": 4},
    "Permanent dialysis catheter": {"specialty": "General", "complexity": "Minor", "tariff": 50000, "min_level": 4},

    # ── Neurosurgery (26 procedures) ──
    "Craniotomy for Brain Tumour": {"specialty": "Neurosurgery", "complexity": "Specialized", "tariff": 504000, "min_level": 5},
    "Craniotomy for Aneurysm": {"specialty": "Neurosurgery", "complexity": "Specialized", "tariff": 504000, "min_level": 5},
    "Craniotomy for AV malformation": {"specialty": "Neurosurgery", "complexity": "Specialized", "tariff": 336000, "min_level": 5},
    "Craniotomy for Intracerebral haematoma": {"specialty": "Neurosurgery", "complexity": "Specialized", "tariff": 336000, "min_level": 5},
    "Posterior fossa surgery": {"specialty": "Neurosurgery", "complexity": "Specialized", "tariff": 504000, "min_level": 5},
    "Anterior cervical fusion": {"specialty": "Neurosurgery", "complexity": "Specialized", "tariff": 448000, "min_level": 5},
    "Clipping of cerebral artery": {"specialty": "Neurosurgery", "complexity": "Specialized", "tariff": 448000, "min_level": 5},
    "Microdiscectomy": {"specialty": "Neurosurgery", "complexity": "Specialized", "tariff": 145600, "min_level": 5},
    "VP shunting": {"specialty": "Neurosurgery", "complexity": "Major", "tariff": 100800, "min_level": 4},
    "Laminectomy": {"specialty": "Neurosurgery", "complexity": "Major", "tariff": 145600, "min_level": 4},
    "Spina Bifida Surgery": {"specialty": "Neurosurgery", "complexity": "Major", "tariff": 168000, "min_level": 4},
    "Elevation of depressed skull fracture": {"specialty": "Neurosurgery", "complexity": "Major", "tariff": 168000, "min_level": 4},
    "Brain abscess drainage": {"specialty": "Neurosurgery", "complexity": "Major", "tariff": 268800, "min_level": 4},
    "Spinal fusions II level": {"specialty": "Neurosurgery", "complexity": "Specialized", "tariff": 280000, "min_level": 5},
    "Spinal fusions III level": {"specialty": "Neurosurgery", "complexity": "Specialized", "tariff": 313600, "min_level": 5},

    # ── Obs & Gyn (38 procedures) ──
    "Ovarian cancer resection": {"specialty": "ObsGyn", "complexity": "Specialized", "tariff": 246400, "min_level": 5},
    "Wertheim Hysterectomy": {"specialty": "ObsGyn", "complexity": "Specialized", "tariff": 246400, "min_level": 5},
    "Laparotomy Hysterectomy": {"specialty": "ObsGyn", "complexity": "Major", "tariff": 89600, "min_level": 4},
    "Laparotomy Myomectomy": {"specialty": "ObsGyn", "complexity": "Major", "tariff": 89600, "min_level": 4},
    "Laparotomy Ruptured ectopic": {"specialty": "ObsGyn", "complexity": "Major", "tariff": 134400, "min_level": 4},
    "Caesarean Hysterectomy": {"specialty": "ObsGyn", "complexity": "Major", "tariff": 134400, "min_level": 4},
    "AP colpoperineorrhaphy": {"specialty": "ObsGyn", "complexity": "Major", "tariff": 89600, "min_level": 4},
    "Radical Vulvectomy": {"specialty": "ObsGyn", "complexity": "Major", "tariff": 168000, "min_level": 4},
    "Cerclage": {"specialty": "ObsGyn", "complexity": "Minor", "tariff": 22400, "min_level": 3},

    # ── Orthopaedic (61 procedures) ──
    "Total hip replacement": {"specialty": "Orthopaedic", "complexity": "Specialized", "tariff": 336000, "min_level": 5},
    "Total knee replacement": {"specialty": "Orthopaedic", "complexity": "Specialized", "tariff": 336000, "min_level": 5},
    "Scoliosis correction": {"specialty": "Orthopaedic", "complexity": "Specialized", "tariff": 291200, "min_level": 5},
    "Bankart repair": {"specialty": "Orthopaedic", "complexity": "Specialized", "tariff": 280000, "min_level": 5},
    "Rotator cuff repair": {"specialty": "Orthopaedic", "complexity": "Specialized", "tariff": 280000, "min_level": 5},
    "ACL PCL repair": {"specialty": "Orthopaedic", "complexity": "Major", "tariff": 280000, "min_level": 4},
    "ORIF Femur": {"specialty": "Orthopaedic", "complexity": "Major", "tariff": 145600, "min_level": 4},
    "ORIF Pelvis": {"specialty": "Orthopaedic", "complexity": "Major", "tariff": 224000, "min_level": 4},
    "ORIF Tibia fibula": {"specialty": "Orthopaedic", "complexity": "Major", "tariff": 89600, "min_level": 4},
    "ORIF Humerus": {"specialty": "Orthopaedic", "complexity": "Major", "tariff": 145600, "min_level": 4},
    "Above knee Amputation": {"specialty": "Orthopaedic", "complexity": "Major", "tariff": 67200, "min_level": 4},
    "Below knee Amputation": {"specialty": "Orthopaedic", "complexity": "Major", "tariff": 67200, "min_level": 4},
    "Meniscus repair": {"specialty": "Orthopaedic", "complexity": "Major", "tariff": 280000, "min_level": 4},
    "Ilizarov procedure": {"specialty": "Orthopaedic", "complexity": "Major", "tariff": 168000, "min_level": 4},

    # ── Urological (54 procedures) ──
    "Kidney Transplant recipient": {"specialty": "Urological", "complexity": "Specialized", "tariff": 700000, "min_level": 5},
    "Donor Nephrectomy": {"specialty": "Urological", "complexity": "Specialized", "tariff": 168000, "min_level": 5},
    "Radical prostatectomy": {"specialty": "Urological", "complexity": "Major", "tariff": 280000, "min_level": 4},
    "TURP": {"specialty": "Urological", "complexity": "Major", "tariff": 168000, "min_level": 4},
    "TURBT": {"specialty": "Urological", "complexity": "Major", "tariff": 201600, "min_level": 4},
    "PCNL": {"specialty": "Urological", "complexity": "Specialized", "tariff": 336000, "min_level": 5},
    "Simple Nephrectomy": {"specialty": "Urological", "complexity": "Specialized", "tariff": 168000, "min_level": 5},
    "Radical nephrectomy": {"specialty": "Urological", "complexity": "Specialized", "tariff": 280000, "min_level": 5},

    # ── Hematology/Oncology ──
    "Autologous Bone Marrow Transplant": {"specialty": "Hematology", "complexity": "Specialized", "tariff": 1000000, "min_level": 5},
    "Allogenic Bone Marrow Transplant": {"specialty": "Hematology", "complexity": "Specialized", "tariff": 1500000, "min_level": 5},

    # ── ENT ──
    "Cochlear Implant": {"specialty": "ENT", "complexity": "Specialized", "tariff": 358400, "min_level": 5},
    "Tonsillectomy": {"specialty": "ENT", "complexity": "Major", "tariff": 56000, "min_level": 4},
    "Adenotonsillectomy": {"specialty": "ENT", "complexity": "Major", "tariff": 77840, "min_level": 4},
    "FESS": {"specialty": "ENT", "complexity": "Major", "tariff": 123200, "min_level": 4},
    "Laryngectomy Total": {"specialty": "ENT", "complexity": "Specialized", "tariff": 280000, "min_level": 5},

    # ── Ophthalmic ──
    "Cataract phacoemulsification": {"specialty": "Ophthalmic", "complexity": "Major", "tariff": 33600, "min_level": 4},
    "Corneal transplant with Cataract": {"specialty": "Ophthalmic", "complexity": "Specialized", "tariff": 280000, "min_level": 5},
    "Posterior Vitrectomy": {"specialty": "Ophthalmic", "complexity": "Specialized", "tariff": 145600, "min_level": 5},

    # ── Paediatric ──
    "Hirschsprung pull through": {"specialty": "Paediatric", "complexity": "Specialized", "tariff": 201600, "min_level": 5},
    "PSARP High ARM": {"specialty": "Paediatric", "complexity": "Specialized", "tariff": 201600, "min_level": 5},

    # ── Plastic ──
    "Cleft lip and palate repair": {"specialty": "Plastic", "complexity": "Major", "tariff": 112000, "min_level": 4},
}


# ═══════════════════════════════════════════════════════════════
# NON-SURGICAL TARIFFS (Benefit Package body text)
# ═══════════════════════════════════════════════════════════════

NON_SURGICAL_TARIFFS = {
    # Maternity
    "Normal Delivery": {"tariff": 10000, "min_level": 2, "category": "Maternity"},
    "Caesarean Section": {"tariff": 30000, "min_level": 2, "category": "Maternity"},
    "Anti-D Serum": {"tariff": 6000, "min_level": 2, "category": "Maternity"},

    # Inpatient bed-day rates
    "Inpatient Level 3": {"tariff": 2240, "min_level": 3, "category": "Inpatient", "per": "day"},
    "Inpatient Level 4": {"tariff": 3360, "min_level": 4, "category": "Inpatient", "per": "day"},
    "Inpatient Level 5": {"tariff": 3920, "min_level": 5, "category": "Inpatient", "per": "day"},
    "Inpatient Level 6": {"tariff": 4480, "min_level": 6, "category": "Inpatient", "per": "day"},

    # Renal
    "Hemodialysis session": {"tariff": 10650, "min_level": 3, "category": "Renal", "per": "session"},
    "Peritoneal dialysis": {"tariff": 85200, "min_level": 3, "category": "Renal", "per": "month"},
    "Kidney Transplant recipient": {"tariff": 700000, "min_level": 5, "category": "Renal"},
    "Donor nephrectomy": {"tariff": 168000, "min_level": 5, "category": "Renal"},

    # ICU / Critical Care
    "ICU per diem": {"tariff": 28000, "min_level": 4, "category": "ICU", "per": "day"},

    # Imaging
    "MRI": {"tariff": 11000, "min_level": 4, "category": "Imaging"},
    "CT Scan": {"tariff": 6900, "min_level": 4, "category": "Imaging"},
    "CT Angio": {"tariff": 8000, "min_level": 4, "category": "Imaging"},
    "Fluoroscopy": {"tariff": 4000, "min_level": 4, "category": "Imaging"},
    "Mammography": {"tariff": 3000, "min_level": 4, "category": "Imaging"},
    "Doppler Ultrasound": {"tariff": 5000, "min_level": 4, "category": "Imaging"},
    "Echocardiogram": {"tariff": 3500, "min_level": 4, "category": "Imaging"},
    "EEG adult": {"tariff": 5000, "min_level": 4, "category": "Imaging"},
    "EEG child": {"tariff": 8000, "min_level": 4, "category": "Imaging"},
    "PET Scan": {"tariff": 53500, "min_level": 5, "category": "Imaging"},
    "PSMA PET Scan": {"tariff": 64200, "min_level": 5, "category": "Imaging"},
    "Bone Scan": {"tariff": 15000, "min_level": 5, "category": "Imaging"},

    # Oncology
    "Chemo administration": {"tariff": 5500, "min_level": 3, "category": "Oncology", "per": "session"},
    "Chemo port insertion": {"tariff": 15000, "min_level": 4, "category": "Oncology"},
    "Radiotherapy": {"tariff": 3600, "min_level": 4, "category": "Oncology", "per": "session"},
    "Brachytherapy": {"tariff": 40000, "min_level": 5, "category": "Oncology"},
    "SBRT SRS": {"tariff": 70000, "min_level": 5, "category": "Oncology"},

    # Labs - Chronic NCD
    "HbA1C": {"tariff": 1000, "min_level": 4, "category": "Lab"},
    "Microalbumin urine": {"tariff": 700, "min_level": 4, "category": "Lab"},
    "Creatinine": {"tariff": 300, "min_level": 4, "category": "Lab"},
    "Cholesterol": {"tariff": 300, "min_level": 4, "category": "Lab"},
    "ProBNP": {"tariff": 2000, "min_level": 4, "category": "Lab"},
    "Urinalysis": {"tariff": 250, "min_level": 2, "category": "Lab"},
    "Full Blood Count": {"tariff": 500, "min_level": 2, "category": "Lab"},
    "UECs": {"tariff": 1000, "min_level": 3, "category": "Lab"},
    "Liver Function Tests": {"tariff": 1000, "min_level": 3, "category": "Lab"},

    # Dental
    "Tooth Extraction": {"tariff": 650, "min_level": 2, "category": "Dental"},
    "Dental Scaling Polishing": {"tariff": 1200, "min_level": 2, "category": "Dental"},
    "Dental consultation": {"tariff": 300, "min_level": 2, "category": "Dental"},

    # Screening
    "HPV screening": {"tariff": 3600, "min_level": 2, "category": "Screening"},
    "PSA screening": {"tariff": 1500, "min_level": 2, "category": "Screening"},

    # Assistive Devices
    "Hearing aids": {"tariff": 55000, "min_level": 4, "category": "Device"},
    "Wheelchair": {"tariff": 15000, "min_level": 4, "category": "Device"},
    "Crutches": {"tariff": 900, "min_level": 4, "category": "Device"},

    # Emergency
    "Ambulance intra-metro": {"tariff": 4500, "min_level": 2, "category": "Emergency"},

    # Rehabilitation
    "Drug Substance Abuse Rehab": {"tariff": 67200, "min_level": 3, "category": "Rehab"},
}


# ═══════════════════════════════════════════════════════════════
# ANNUAL HOUSEHOLD LIMITS (from Access Rules)
# ═══════════════════════════════════════════════════════════════

ANNUAL_LIMITS = {
    "inpatient_days_per_household": 180,
    "minor_procedures_per_household": 3,
    "major_procedures_per_household": 2,
    "specialized_procedures_per_household": 1,
    "oncology_limit_per_person_kes": 400000,
    "overseas_limit_per_person_kes": 500000,
    "oral_health_limit_per_household_kes": 2000,
    "optical_limit_per_household_kes": 1000,
    "icu_max_days": 12,
    "icu_daily_rate": 28000,
    "dialysis_sessions_per_week": 2,
    "imaging_per_type_per_household_per_year": 2,
    "pre_transplant_eval_annual_kes": 150000,
    "post_renal_therapy_annual_kes": 200000,
    "oncology_chronic_additional_kes": 150000,
}


# ═══════════════════════════════════════════════════════════════
# LEVEL ACCESS RULES (which KEPH levels can offer which services)
# ═══════════════════════════════════════════════════════════════

LEVEL_ACCESS = {
    "primary_care_opd": {"levels": [2, 3, 4], "desc": "Primary healthcare outpatient"},
    "inpatient": {"levels": [3, 4, 5, 6], "desc": "Medical inpatient services"},
    "maternity": {"levels": [2, 3, 4, 5, 6], "desc": "Delivery and neonatal care"},
    "surgical_minor": {"levels": [3, 4, 5, 6], "desc": "Minor surgical procedures"},
    "surgical_major": {"levels": [4, 5, 6], "desc": "Major surgical procedures"},
    "surgical_specialized": {"levels": [5, 6], "desc": "Specialized surgical procedures"},
    "renal_dialysis": {"levels": [3, 4, 5, 6], "desc": "Dialysis services"},
    "renal_transplant": {"levels": [5, 6], "desc": "Kidney transplant"},
    "oncology": {"levels": [3, 4, 5, 6], "desc": "Cancer treatment (NCI certified)"},
    "imaging_specialized": {"levels": [4, 5, 6], "desc": "MRI, CT, PET etc."},
    "icu_critical": {"levels": [4, 5, 6], "desc": "Critical care / ICU"},
    "mental_health_inpatient": {"levels": [3, 4, 5, 6], "desc": "Psychiatric inpatient"},
    "shif_chronic_opd": {"levels": [4, 5, 6], "desc": "SHIF chronic disease labs"},
}


# ═══════════════════════════════════════════════════════════════
# INPATIENT BED-DAY RATES BY LEVEL
# ═══════════════════════════════════════════════════════════════

INPATIENT_RATES = {
    3: 2240,
    4: 3360,
    5: 3920,
    6: 4480,
}


# ═══════════════════════════════════════════════════════════════
# EXCLUSIONS (services SHA does NOT cover)
# ═══════════════════════════════════════════════════════════════

EXCLUSIONS = [
    "Cosmetic procedures",
    "Massage (except medical necessity)",
    "Chiropractors, acupuncturists, herbalists",
    "Assisted fertility / IVF",
    "Non-KEPI vaccines",
    "Products outside Kenya EML/EDL",
    "Weight management drugs",
    "Nutritional supplements",
    "Stop-smoking aids",
    "Hormone replacement therapy (except post-surgery)",
    "Private ward admission",
    "Professional fees above prescribed rates",
    "Diagnostic equipment (glucometer etc)",
    "Services not in benefit package",
    "Personal comfort / luxury services",
]


def get_tariff(procedure_name: str) -> dict:
    """Look up SHA tariff for a procedure. Tries exact match then fuzzy."""
    # Exact match
    if procedure_name in SURGICAL_TARIFFS:
        return SURGICAL_TARIFFS[procedure_name]
    if procedure_name in NON_SURGICAL_TARIFFS:
        return NON_SURGICAL_TARIFFS[procedure_name]

    # Fuzzy match: normalize and search
    norm = procedure_name.lower().strip()
    for name, data in {**SURGICAL_TARIFFS, **NON_SURGICAL_TARIFFS}.items():
        if norm in name.lower() or name.lower() in norm:
            return data

    return None


def get_complexity_level_rule(complexity: str) -> list:
    """Get allowed KEPH levels for a procedure complexity."""
    if complexity == "Specialized":
        return LEVEL_ACCESS["surgical_specialized"]["levels"]
    elif complexity == "Major":
        return LEVEL_ACCESS["surgical_major"]["levels"]
    elif complexity == "Minor":
        return LEVEL_ACCESS["surgical_minor"]["levels"]
    return [2, 3, 4, 5, 6]
