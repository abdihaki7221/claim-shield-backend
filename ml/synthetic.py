"""
Generate synthetic Kenyan health insurance claims with ALL fraud patterns
including age-procedure, gender-procedure, and LOS anomalies.
These are used for ML model training.
"""
import pandas as pd
import numpy as np
import random
from datetime import datetime, timedelta

COUNTIES = ["Nairobi","Mombasa","Kisumu","Nakuru","Eldoret","Kiambu","Machakos","Nyeri",
            "Mandera","Wajir","Kilifi","Bungoma","Homa Bay","Migori","Kakamega","Meru","Garissa"]

FACILITIES = [
    ("Kenyatta National Hospital","Nairobi",5),("Moi Teaching Hospital","Uasin Gishu",5),
    ("Coast Provincial General Hospital","Mombasa",4),("Machakos Level 5 Hospital","Machakos",4),
    ("Nakuru Level 5 Hospital","Nakuru",4),("Mama Lucy Kibaki Hospital","Nairobi",4),
    ("Thika Level 5 Hospital","Kiambu",4),("Pumwani Maternity Hospital","Nairobi",4),
    ("Isiolo County Referral Hospital","Isiolo",3),("Narok County Referral Hospital","Narok",3),
    ("Migori County Referral Hospital","Migori",3),("Homa Bay County Referral Hospital","Homa Bay",3),
    ("Itete Dispensary","Kakamega",2),("Ngong Hills Health Centre","Kajiado",2),
    ("Kibera South Health Centre","Nairobi",2),("Kayole 1 Health Centre","Nairobi",2),
]

PROCS = [
    ("SHA-01-001","Outpatient Consultation",1500,"OPD"),
    ("SHA-01-002","Specialist Consultation",3500,"OPD"),
    ("SHA-02-001","Full Blood Count",800,"LAB"),
    ("SHA-02-002","Renal Function Tests",1500,"LAB"),
    ("SHA-03-001","Chest X-Ray",2500,"RAD"),
    ("SHA-03-004","MRI - Brain",25000,"RAD"),
    ("SHA-04-001","Normal Delivery",25000,"MAT"),
    ("SHA-04-002","Caesarean Section",80000,"MAT-CS"),
    ("SHA-05-002","Appendectomy",120000,"SURG-MAJOR"),
    ("SHA-05-003","Cardiac Surgery",450000,"SURG-MAJOR"),
    ("SHA-06-001","ICU Admission",35000,"ICU"),
    ("SHA-07-001","Dialysis Session",12000,"DIALYSIS"),
    ("SHA-08-001","Chemotherapy Cycle",85000,"ONCO"),
]

ICD = ["1C62","BA80","DA90","KA00","5A11","JA65","CA00","2A00","1A00","FA20","8B20","DB30"]

# Expected LOS per procedure category
EXPECTED_LOS = {
    "OPD": 0, "LAB": 0, "RAD": 0, "MAT": 2, "MAT-CS": 4,
    "SURG-MAJOR": 7, "ICU": 5, "DIALYSIS": 0, "ONCO": 2,
}


def generate(count: int = 500, fraud_rate: float = 0.2) -> pd.DataFrame:
    rows = []

    for i in range(count):
        fac = random.choice(FACILITIES)
        proc_code, proc_name, tariff, proc_cat = random.choice(PROCS)
        is_fraud = random.random() < fraud_rate

        # Defaults: legitimate claim
        age = random.randint(18, 70)
        gender = random.choice(["M", "F"])
        mult = 0.8 + random.random() * 0.4  # 80%-120% of tariff
        level = fac[2]
        hour = random.randint(7, 18)
        los = EXPECTED_LOS.get(proc_cat, 0) + random.randint(0, 2)
        icd = random.choice(ICD)

        # For obstetric procedures, use appropriate demographics
        if proc_code in ("SHA-04-001", "SHA-04-002") and not is_fraud:
            gender = "F"
            age = random.randint(18, 42)
            icd = random.choice(["KA00", "KA21"])

        # For cardiac surgery, use appropriate age
        if proc_code == "SHA-05-003" and not is_fraud:
            age = random.randint(40, 75)
            icd = "BA80"

        fraud_type = "legitimate"

        if is_fraud:
            pattern = random.choice([
                "upcoding", "inflated_amount", "facility_mismatch",
                "after_hours", "gender_impossible", "age_too_young",
                "age_too_old", "excessive_los", "zero_los_inpatient",
                "outpatient_with_los", "diagnosis_mismatch",
            ])

            if pattern == "gender_impossible":
                # Male patient with obstetric procedure
                gender = "M"
                age = random.randint(25, 55)
                proc_code = random.choice(["SHA-04-001", "SHA-04-002"])
                proc_name = "Normal Delivery" if proc_code == "SHA-04-001" else "Caesarean Section"
                tariff = 25000 if proc_code == "SHA-04-001" else 80000
                icd = random.choice(["KA00", "KA21"])
                los = random.randint(1, 4)
                fraud_type = "gender_impossible"

            elif pattern == "age_too_young":
                choice = random.choice(["young_delivery", "young_cardiac", "young_dialysis"])
                if choice == "young_delivery":
                    age = random.randint(0, 10)
                    gender = random.choice(["F", "M"])  # sometimes wrong gender too
                    proc_code = random.choice(["SHA-04-001", "SHA-04-002"])
                    proc_name = "Normal Delivery" if proc_code == "SHA-04-001" else "Caesarean Section"
                    tariff = 25000 if proc_code == "SHA-04-001" else 80000
                    icd = "KA00"
                    los = random.randint(1, 3)
                elif choice == "young_cardiac":
                    age = random.randint(0, 14)
                    proc_code = "SHA-05-003"
                    proc_name = "Cardiac Surgery"
                    tariff = 450000
                    icd = "BA80"
                    los = random.randint(7, 14)
                else:
                    age = random.randint(0, 4)
                    proc_code = "SHA-07-001"
                    proc_name = "Dialysis Session"
                    tariff = 12000
                    icd = "JA65"
                    los = 0
                fraud_type = "age_too_young"

            elif pattern == "age_too_old":
                age = random.randint(56, 90)
                gender = random.choice(["F", "M"])
                proc_code = random.choice(["SHA-04-001", "SHA-04-002"])
                proc_name = "Normal Delivery" if proc_code == "SHA-04-001" else "Caesarean Section"
                tariff = 25000 if proc_code == "SHA-04-001" else 80000
                icd = random.choice(["KA00", "KA21"])
                los = random.randint(1, 4)
                fraud_type = "age_too_old"

            elif pattern == "upcoding":
                proc_code = random.choice(["SHA-05-003", "SHA-06-001", "SHA-08-001"])
                proc = next(p for p in PROCS if p[0] == proc_code)
                proc_name, tariff = proc[1], proc[2]
                icd = random.choice(["1C62", "DB30", "CA00", "1A00"])  # cheap diagnosis
                mult = 1.0 + random.random() * 0.5
                fraud_type = "upcoding"

            elif pattern == "inflated_amount":
                mult = 3 + random.random() * 3  # 3x-6x tariff
                fraud_type = "inflated_amount"

            elif pattern == "facility_mismatch":
                fac = random.choice([f for f in FACILITIES if f[2] == 2])
                level = 2
                proc_code = random.choice(["SHA-05-003", "SHA-06-001", "SHA-04-002", "SHA-08-001"])
                proc = next(p for p in PROCS if p[0] == proc_code)
                proc_name, tariff = proc[1], proc[2]
                fraud_type = "facility_mismatch"

            elif pattern == "after_hours":
                hour = random.choice([0, 1, 2, 3, 4, 23])
                mult = 1.5 + random.random() * 2
                fraud_type = "after_hours"

            elif pattern == "excessive_los":
                # Procedure with way too many days
                los = EXPECTED_LOS.get(proc_cat, 0) * 4 + random.randint(10, 30)
                fraud_type = "excessive_los"

            elif pattern == "zero_los_inpatient":
                # Major surgery with 0 days stay
                proc_code = random.choice(["SHA-05-003", "SHA-05-002"])
                proc = next(p for p in PROCS if p[0] == proc_code)
                proc_name, tariff = proc[1], proc[2]
                los = 0
                fraud_type = "zero_los_inpatient"

            elif pattern == "outpatient_with_los":
                proc_code = random.choice(["SHA-01-001", "SHA-02-001", "SHA-03-001"])
                proc = next(p for p in PROCS if p[0] == proc_code)
                proc_name, tariff = proc[1], proc[2]
                los = random.randint(5, 15)
                fraud_type = "outpatient_with_los"

            elif pattern == "diagnosis_mismatch":
                icd = random.choice(["1A00", "DB30", "1C62"])
                proc_code = random.choice(["SHA-05-003", "SHA-07-001", "SHA-08-001"])
                proc = next(p for p in PROCS if p[0] == proc_code)
                proc_name, tariff = proc[1], proc[2]
                fraud_type = "diagnosis_mismatch"

        amount = round(tariff * mult)
        month = random.randint(1, 6)
        day = random.randint(1, 28)
        claim_date = f"2025-{month:02d}-{day:02d}"
        admit = datetime(2025, month, day)
        discharge = (admit + timedelta(days=los)).strftime("%Y-%m-%d")

        rows.append({
            "claim_ref": f"CLM-{str(2025000+i).zfill(7)}",
            "patient_id": f"SHA-{random.randint(100000000,999999999)}",
            "patient_age": age,
            "patient_gender": gender,
            "facility_name": fac[0],
            "facility_level": level,
            "county": fac[1],
            "procedure_code": proc_code,
            "procedure_name": proc_name,
            "icd11_code": icd,
            "amount": amount,
            "billed_amount": amount,
            "claim_date": claim_date,
            "admission_date": claim_date,
            "discharge_date": discharge,
            "length_of_stay": los,
            "submission_hour": hour,
            "is_fraud": 1 if is_fraud else 0,
        })

    # Inject duplicates
    for j in range(int(count * 0.03)):
        orig = random.choice(rows)
        dup = dict(orig)
        dup["claim_ref"] = f"CLM-{str(2025000+count+j).zfill(7)}"
        dup["amount"] = round(orig["amount"] * (0.95 + random.random() * 0.1))
        dup["is_fraud"] = 1
        rows.append(dup)

    return pd.DataFrame(rows)
