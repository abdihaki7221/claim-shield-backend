"""
ClaimShield AI — Facility & Practitioner Verification Service
=============================================================
Integrates with:
  1. HIE Facility Registry (api.safaricom.co.ke) — hospital details, bed counts, KEPH level, status
  2. DHA Practitioner Registry (api.dha.go.ke) — doctor license, specialty, active status

Rate-limiting: Batches of 3 requests with 1.5s delay between batches to avoid API throttling.
Caching: Results cached per session to avoid duplicate calls for the same FR code.
Logging: Every request and response is logged to stdout for backend visibility.
"""
import httpx
import base64
import re
import asyncio
import time
from datetime import datetime
from typing import Optional, Dict, List, Tuple
from shared.config import settings

# In-memory cache (persists for app lifetime)
_facility_cache: Dict[str, dict] = {}
_practitioner_cache: Dict[str, dict] = {}
_hie_token: Dict[str, str] = {"token": "", "expires_at": 0}

BATCH_SIZE = 3           # Requests per batch
BATCH_DELAY_SEC = 1.5    # Seconds between batches
REQUEST_TIMEOUT = 15     # Seconds per request


def _log(tag: str, msg: str):
    """Print timestamped log line visible in backend console."""
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] [{tag}] {msg}")


# ═══════════════════════════════════════════════════════════════
# HIE FACILITY REGISTRY
# ═══════════════════════════════════════════════════════════════

async def _hie_get_token() -> str:
    """Get OAuth token from HIE API. Caches until expiry."""
    now = time.time()
    if _hie_token["token"] and _hie_token["expires_at"] > now:
        return _hie_token["token"]

    if not settings.HIE_AUTH_USER or settings.HIE_AUTH_USER.startswith("your_"):
        _log("HIE", "⚠ HIE credentials not configured (HIE_AUTH_USER/HIE_AUTH_PASS in .env)")
        return ""

    creds = base64.b64encode(
        f"{settings.HIE_AUTH_USER}:{settings.HIE_AUTH_PASS}".encode()
    ).decode()

    _log("HIE-AUTH", f"Requesting OAuth token from {settings.HIE_API_BASE}...")

    try:
        async with httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT) as client:
            r = await client.get(
                f"{settings.HIE_API_BASE}/oauth/v1/generate?grant_type=client_credentials",
                headers={"Authorization": f"Basic {creds}"}
            )
            _log("HIE-AUTH", f"Response: {r.status_code}")
            if r.status_code == 200:
                data = r.json()
                token = data.get("access_token", "")
                expires_in = int(data.get("expires_in", 3500))
                _hie_token["token"] = token
                _hie_token["expires_at"] = now + expires_in - 60  # Refresh 60s early
                _log("HIE-AUTH", f"✓ Token obtained (expires in {expires_in}s)")
                return token
            else:
                _log("HIE-AUTH", f"✗ Auth failed: {r.text[:200]}")
    except Exception as e:
        _log("HIE-AUTH", f"✗ Connection error: {e}")

    return ""


async def fetch_facility(fr_code: str) -> Optional[dict]:
    """Fetch single facility from HIE registry by FR code."""
    if not fr_code or not fr_code.strip():
        return None

    fr_code = fr_code.strip()

    # Check cache
    if fr_code in _facility_cache:
        _log("HIE-CACHE", f"Cache hit: {fr_code}")
        return _facility_cache[fr_code]

    token = await _hie_get_token()
    if not token:
        return None

    _log("HIE-FETCH", f"Querying facility: {fr_code}")

    try:
        async with httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT) as client:
            r = await client.post(
                f"{settings.HIE_API_BASE}/hie/api/v2/facility/search",
                json={"identifierType": "fr-code", "identifier": fr_code},
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                }
            )

            if r.status_code == 200:
                data = r.json()
                count = data.get("count", 0)
                if count > 0 and data.get("results"):
                    facility = data["results"][0]
                    parsed = _parse_facility(facility)
                    _facility_cache[fr_code] = parsed
                    _log("HIE-FETCH", f"✓ {fr_code} → {parsed['name']} | Level {parsed['keph_level']} | "
                                     f"Beds: {parsed['total_beds']} (ICU:{parsed['icu_beds']}, Dialysis:{parsed['dialysis_beds']}) | "
                                     f"Status: {parsed['operational_status']}")
                    return parsed
                else:
                    _log("HIE-FETCH", f"✗ {fr_code} → Not found in registry (count=0)")
            elif r.status_code == 401:
                _log("HIE-FETCH", f"✗ {fr_code} → 401 Unauthorized. Token may be expired, clearing cache.")
                _hie_token["token"] = ""
            elif r.status_code == 429:
                _log("HIE-FETCH", f"✗ {fr_code} → 429 Rate limited! Waiting before retry...")
                await asyncio.sleep(5)
            else:
                _log("HIE-FETCH", f"✗ {fr_code} → HTTP {r.status_code}: {r.text[:150]}")

    except httpx.TimeoutException:
        _log("HIE-FETCH", f"✗ {fr_code} → Timeout after {REQUEST_TIMEOUT}s")
    except Exception as e:
        _log("HIE-FETCH", f"✗ {fr_code} → Error: {e}")

    return None


def _parse_facility(raw: dict) -> dict:
    """Parse raw HIE response into normalized facility object."""
    bed = raw.get("bedOccupancy") or {}

    keph_str = raw.get("kephLevel", "")
    keph_num = 0
    m = re.search(r'(\d+)', keph_str)
    if m:
        keph_num = int(m.group(1))

    op_status = "UNKNOWN"
    for s in (raw.get("operationalStatus") or []):
        op_status = s.get("operationalStatus", "UNKNOWN")
        break

    return {
        "registration_number": raw.get("registrationNumber", ""),
        "fr_code": raw.get("frCode", ""),
        "name": raw.get("officialName", ""),
        "keph_level": keph_num,
        "keph_level_raw": keph_str,
        "operational_status": op_status,
        "facility_type": raw.get("facilityType", ""),
        "ownership": raw.get("facilityOwnership", ""),
        "county": (raw.get("address") or {}).get("county", ""),
        "sub_county": (raw.get("address") or {}).get("subCounty", ""),
        "latitude": (raw.get("address") or {}).get("latitude"),
        "longitude": (raw.get("address") or {}).get("longitude"),
        "total_beds": bed.get("totalBeds", 0),
        "normal_beds": bed.get("normalBeds", 0),
        "icu_beds": bed.get("icuBeds", 0),
        "hdu_beds": bed.get("hduBeds", 0),
        "dialysis_beds": bed.get("dialysisBeds", 0),
        "cots": bed.get("numberOfCots", 0),
        "sha_contracted_services": raw.get("shaContractedServices") or [],
        "approved_services": raw.get("approvedServices") or [],
    }


# ═══════════════════════════════════════════════════════════════
# BATCH FACILITY FETCH (with rate limiting)
# ═══════════════════════════════════════════════════════════════

async def fetch_facilities_batch(fr_codes: List[str]) -> Dict[str, dict]:
    """
    Fetch multiple facilities in rate-limited batches.
    Returns dict: fr_code → facility_data
    Logs every request to backend console.
    """
    unique_codes = list(set(code.strip() for code in fr_codes if code and code.strip()))

    if not unique_codes:
        _log("HIE-BATCH", "No FR codes to fetch")
        return {}

    # Check which ones are already cached
    to_fetch = [c for c in unique_codes if c not in _facility_cache]
    cached = {c: _facility_cache[c] for c in unique_codes if c in _facility_cache}

    if cached:
        _log("HIE-BATCH", f"Cache hits: {len(cached)} facilities already fetched")

    if not to_fetch:
        _log("HIE-BATCH", f"All {len(unique_codes)} facilities found in cache")
        return cached

    _log("HIE-BATCH", f"{'='*55}")
    _log("HIE-BATCH", f"  Fetching {len(to_fetch)} facilities from HIE Registry")
    _log("HIE-BATCH", f"  Batch size: {BATCH_SIZE} | Delay: {BATCH_DELAY_SEC}s between batches")
    _log("HIE-BATCH", f"  Estimated time: {((len(to_fetch) / BATCH_SIZE) * BATCH_DELAY_SEC):.0f}s")
    _log("HIE-BATCH", f"{'='*55}")

    results = dict(cached)
    total = len(to_fetch)
    fetched = 0
    failed = 0

    # Process in batches
    for batch_start in range(0, total, BATCH_SIZE):
        batch = to_fetch[batch_start:batch_start + BATCH_SIZE]
        batch_num = (batch_start // BATCH_SIZE) + 1
        total_batches = (total + BATCH_SIZE - 1) // BATCH_SIZE

        _log("HIE-BATCH", f"── Batch {batch_num}/{total_batches} ({len(batch)} facilities) ──")

        for fr_code in batch:
            fac = await fetch_facility(fr_code)
            if fac:
                results[fr_code] = fac
                fetched += 1
            else:
                failed += 1

        # Rate-limit delay between batches (not after the last one)
        if batch_start + BATCH_SIZE < total:
            _log("HIE-BATCH", f"  ⏳ Rate-limit pause ({BATCH_DELAY_SEC}s)...")
            await asyncio.sleep(BATCH_DELAY_SEC)

    _log("HIE-BATCH", f"{'='*55}")
    _log("HIE-BATCH", f"  ✓ Fetched: {fetched} | ✗ Failed: {failed} | 📦 Cached: {len(cached)}")
    _log("HIE-BATCH", f"  Total available: {len(results)}/{len(unique_codes)}")
    _log("HIE-BATCH", f"{'='*55}")

    return results


# ═══════════════════════════════════════════════════════════════
# ENRICH CLAIMS WITH FACILITY DATA
# ═══════════════════════════════════════════════════════════════
def enrich_claims_with_facility_data(claims: List[dict], facility_data: Dict[str, dict]) -> List[dict]:
    """
    Fill in missing claim fields from facility registry data.
    If claim has fr_code but no facility_name/facility_level/county,
    the API data fills those gaps.
    """
    enriched_count = 0
    for claim in claims:
        fr_code = claim.get("fr_code", "").strip()
        if not fr_code or fr_code not in facility_data:
            continue

        fac = facility_data[fr_code]

        # Fill facility_name if empty or generic
        if not claim.get("facility_name") or claim["facility_name"] in ("Unknown", "", "N/A"):
            claim["facility_name"] = fac["name"]

        # Fill facility_level from API (only if CSV didn't provide one)
        if claim.get("facility_level") is None:
            claim["facility_level"] = fac["keph_level"]

        # Fill county if empty
        if not claim.get("county") or claim["county"] in ("", "N/A"):
            claim["county"] = fac["county"]

        enriched_count += 1

    # Clean up any internal fields that would crash the DB ORM
    for claim in claims:
        claim.pop("_facility_verified", None)
        claim.pop("_facility_data", None)

    if enriched_count > 0:
        _log("ENRICH", f"Enriched {enriched_count} claims with facility registry data")

    return claims


# ═══════════════════════════════════════════════════════════════
# PRACTITIONER VERIFICATION (DHA API)
# ═══════════════════════════════════════════════════════════════

async def fetch_practitioner(id_number: str, id_type: str = "National ID") -> Optional[dict]:
    """Fetch practitioner details from DHA registry."""
    if not id_number:
        return None

    cache_key = f"{id_type}:{id_number}"
    if cache_key in _practitioner_cache:
        return _practitioner_cache[cache_key]

    if not settings.DHA_API_KEY or settings.DHA_API_KEY.startswith("your_"):
        return None

    _log("DHA", f"Querying practitioner: {id_number}")

    try:
        async with httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT) as client:
            r = await client.get(
                f"{settings.DHA_API_BASE}/v1/practitioner-search",
                params={"identification_type": id_type, "identification_number": id_number},
                headers={"Authorization": f"Bearer {settings.DHA_API_KEY}"}
            )
            if r.status_code == 200:
                data = r.json()
                msg = data.get("message", {})
                if msg and msg.get("membership"):
                    parsed = _parse_practitioner(msg)
                    _practitioner_cache[cache_key] = parsed
                    _log("DHA", f"✓ {id_number} → {parsed['full_name']} | {parsed['status']} | {parsed['specialty']}")
                    return parsed
                else:
                    _log("DHA", f"✗ {id_number} → Not found in DHA registry")
            else:
                _log("DHA", f"✗ {id_number} → HTTP {r.status_code}")
    except Exception as e:
        _log("DHA", f"✗ {id_number} → Error: {e}")

    return None


def _parse_practitioner(msg: dict) -> dict:
    m = msg.get("membership", {})
    pro = msg.get("professional_details", {})
    licenses = msg.get("licenses", [])

    current_license = None
    now = datetime.utcnow().date()
    for lic in licenses:
        try:
            end = datetime.strptime(lic.get("license_end", ""), "%Y-%m-%d").date()
            start = datetime.strptime(lic.get("license_start", ""), "%Y-%m-%d").date()
            if start <= now <= end:
                current_license = lic
                break
        except:
            continue

    return {
        "full_name": m.get("full_name", ""),
        "status": m.get("status", ""),
        "specialty": m.get("specialty", "") or pro.get("specialty", ""),
        "is_active": m.get("is_active", 0) == 1,
        "is_withdrawn": m.get("is_withdrawn", 0) == 1,
        "withdrawal_reason": m.get("withdrawal_reason", ""),
        "license_expires_in_days": m.get("license_expires_in_days", 0),
        "licensing_body": m.get("licensing_body", ""),
        "professional_cadre": pro.get("professional_cadre", ""),
        "practice_type": pro.get("practice_type", ""),
        "educational_qualifications": pro.get("educational_qualifications", ""),
        "current_license": current_license,
        "all_licenses": licenses,
        "registration_id": m.get("registration_id", ""),
    }


# ═══════════════════════════════════════════════════════════════
# FRAUD RULES USING VERIFIED DATA
# ═══════════════════════════════════════════════════════════════

def validate_facility_claim(claim: dict, facility: dict) -> List[dict]:
    """Run fraud checks using verified facility data from HIE registry."""
    violations = []
    # FAC000: Phantom facility — FR code returned empty from government registry
    if facility is None or facility == {}:
        fr_code = claim.get("fr_code", "unknown")
        violations.append({"rule_id": "FAC000", "rule_name": "Phantom Facility — Not in Government Registry",
            "severity": "critical", "category": "Facility Verification",
            "description": f"Facility with FR code '{fr_code}' does NOT exist in the government facility registry (HIE). "
                          f"All legitimate facilities must be registered with KMPDC. "
                          f"This is a strong indicator of a phantom/ghost facility submitting fraudulent claims.",
            "confidence": 0.99})
        return violations  # No point checking other rules if facility doesn't exist

    fname = facility.get("name", "Unknown")
    
    if not facility:
        return violations

    fname = facility.get("name", "Unknown")

    # FAC001: Facility SUSPENDED/CLOSED
    status = facility.get("operational_status", "").upper()
    if status in ("SUSPENDED", "CLOSED", "DECOMMISSIONED"):
        violations.append({"rule_id": "FAC001", "rule_name": "Suspended Facility",
            "severity": "critical", "category": "Facility Verification",
            "description": f"'{fname}' is {status} per KMPDC registry. Claims from non-operational facilities are invalid.",
            "confidence": 0.99})

    # FAC002: KEPH Level mismatch
    claim_level = claim.get("facility_level")
    registry_level = facility.get("keph_level", 0)
    if claim_level and registry_level:
        try:
            cl = int(claim_level)
            if cl != registry_level:
                violations.append({"rule_id": "FAC002", "rule_name": "KEPH Level Mismatch",
                    "severity": "high", "category": "Facility Verification",
                    "description": f"Claim states Level {cl} but registry shows Level {registry_level} ({facility['keph_level_raw']}). Possible upcoding.",
                    "confidence": 0.92})
        except: pass

    # FAC003: ICU without beds
    proc = str(claim.get("procedure_name", "")).lower()
    code = claim.get("procedure_code", "")
    if ("icu" in proc or code == "SHA-06-001") and facility.get("icu_beds", 0) == 0:
        violations.append({"rule_id": "FAC003", "rule_name": "ICU Billing Without ICU Beds",
            "severity": "critical", "category": "Facility Verification",
            "description": f"ICU billed but '{fname}' has 0 ICU beds (Total: {facility['total_beds']}, ICU: 0). "
                          f"Verified from government facility registry.",
            "confidence": 0.97})

    # FAC004: Dialysis without capacity
    if ("dialysis" in proc or "hemodialysis" in proc or code == "SHA-07-001") and facility.get("dialysis_beds", 0) == 0:
        violations.append({"rule_id": "FAC004", "rule_name": "Dialysis Without Capacity",
            "severity": "critical", "category": "Facility Verification",
            "description": f"Dialysis billed but '{fname}' has 0 dialysis stations per registry.",
            "confidence": 0.97})

    # FAC005: Small facility long stay
    total_beds = facility.get("total_beds", 0)
    if total_beds > 0 and total_beds < 20:
        try:
            los = int(claim.get("length_of_stay", 0))
            if los > 14:
                violations.append({"rule_id": "FAC005", "rule_name": "Small Facility Long Stay",
                    "severity": "medium", "category": "Facility Verification",
                    "description": f"'{fname}' has only {total_beds} beds but patient stayed {los} days.",
                    "confidence": 0.60})
        except: pass

    # FAC006: County mismatch
    cc = str(claim.get("county", "")).upper().strip()
    rc = str(facility.get("county", "")).upper().strip()
    if cc and rc and cc != rc and cc not in ("", "N/A"):
        violations.append({"rule_id": "FAC006", "rule_name": "County Mismatch",
            "severity": "medium", "category": "Facility Verification",
            "description": f"Claim county '{cc}' doesn't match registry county '{rc}' for '{fname}'.",
            "confidence": 0.70})

    return violations


def validate_practitioner_claim(claim: dict, practitioner: dict) -> List[dict]:
    """Run fraud checks using verified practitioner data."""
    violations = []
    if not practitioner:
        return violations

    pname = practitioner.get("full_name", "Unknown")

    if practitioner.get("status", "").lower() != "licensed":
        violations.append({"rule_id": "PRC001", "rule_name": "Unlicensed Practitioner",
            "severity": "critical", "category": "Practitioner Verification",
            "description": f"'{pname}' status is '{practitioner['status']}', not Licensed.",
            "confidence": 0.98})

    if practitioner.get("is_withdrawn"):
        violations.append({"rule_id": "PRC002", "rule_name": "Withdrawn Practitioner",
            "severity": "critical", "category": "Practitioner Verification",
            "description": f"'{pname}' withdrawn. Reason: {practitioner.get('withdrawal_reason', 'N/A')}.",
            "confidence": 0.99})

    days = practitioner.get("license_expires_in_days", 0)
    if days is not None and days < 0:
        violations.append({"rule_id": "PRC003", "rule_name": "Expired License",
            "severity": "critical", "category": "Practitioner Verification",
            "description": f"'{pname}' license expired {abs(days)} days ago.",
            "confidence": 0.96})

    # GP doing specialized surgery
    specialty = (practitioner.get("specialty") or "").upper()
    proc = str(claim.get("procedure_name", "")).lower()
    spec_keywords = ["heart surgery", "craniotomy", "transplant", "aneurysm", "pacemaker",
                     "lobectomy", "oesophagectomy", "gastrectomy", "whipple", "hip replacement", "knee replacement"]
    if any(kw in proc for kw in spec_keywords) and ("MEDICAL DOCTOR" in specialty or not specialty):
        violations.append({"rule_id": "PRC004", "rule_name": "GP Performing Specialist Surgery",
            "severity": "high", "category": "Practitioner Verification",
            "description": f"'{pname}' ({specialty or 'GP'}) performing specialized procedure '{claim.get('procedure_name')}'.",
            "confidence": 0.85})

    return violations
