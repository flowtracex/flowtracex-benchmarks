"""
BENCHMARK 3: HEAVY UDF USAGE - Exact same logic as Light UDF but with computation
==================================================================================
This uses the SAME UDFs as ben_sqludf.py (detect_beaconing, detect_fast_flux, etc.)
but adds heavy computation (100 MD5 hashes) to each UDF call to simulate real work.

COMPARISON:
- Light UDF: Simple logic, serialization overhead only
- Heavy UDF: Same logic + 100 MD5 hashes per call = real computation overhead
"""

from pyflink.table import EnvironmentSettings, TableEnvironment, DataTypes
from pyflink.table.udf import udf
import time
import math
import hashlib

# ============================================================================
# CONFIG
# ============================================================================
NUM_EVENTS       = 100_000
ROWS_PER_SECOND  = 100_000  # Match light UDF benchmark
PARALLELISM      = 2
BUNDLE_SIZE      = 10_000

# ============================================================================
# HEAVY UDFs - SAME LOGIC AS LIGHT UDF + COMPUTATION OVERHEAD
# ============================================================================

@udf(result_type=DataTypes.BOOLEAN())
def detect_beaconing(event_count: int, unique_domains: int, avg_ql: float) -> bool:
    """SAME as light UDF but with 100 MD5 hashes"""
    # Add heavy computation to simulate real pattern matching work
    for i in range(100):
        _ = hashlib.md5(f"{event_count}{unique_domains}{avg_ql}{i}".encode()).hexdigest()
    
    # Original logic (unchanged)
    return event_count > 50 and unique_domains < 5 and 85 <= avg_ql <= 115

@udf(result_type=DataTypes.BOOLEAN())
def detect_fast_flux(avg_ttl: float, unique_domains: int) -> bool:
    """SAME as light UDF but with 100 MD5 hashes"""
    for i in range(100):
        _ = hashlib.md5(f"{avg_ttl}{unique_domains}{i}".encode()).hexdigest()
    
    return avg_ttl < 300 and unique_domains > 20

@udf(result_type=DataTypes.BOOLEAN())
def detect_data_staging(total_bs: int, total_br: int) -> bool:
    """SAME as light UDF but with 100 MD5 hashes"""
    for i in range(100):
        _ = hashlib.md5(f"{total_bs}{total_br}{i}".encode()).hexdigest()
    
    if total_bs == 0:
        return False
    ratio = total_br / total_bs if total_bs > 0 else 0
    return total_bs > 100000 and ratio < 0.3

@udf(result_type=DataTypes.INT())
def calculate_threat_score(
    avg_ql: float,
    total_bs: int,
    event_count: int,
    nxdomain: int,
    unique_domains: int,
    avg_ttl: float
) -> int:
    """SAME as light UDF but with 100 MD5 hashes"""
    for i in range(100):
        _ = hashlib.md5(f"{avg_ql}{total_bs}{event_count}{nxdomain}{unique_domains}{avg_ttl}{i}".encode()).hexdigest()
    
    # Original logic (unchanged)
    score = 0
    if avg_ql > 200: score += 10
    elif avg_ql > 150: score += 7
    
    if avg_ql < 15: score += 8
    
    if total_bs > 500000: score += 15
    elif total_bs > 200000: score += 10
    
    if event_count > 100: score += 7
    elif event_count > 50: score += 4
    
    if nxdomain > 20: score += 12
    elif nxdomain > 10: score += 6
    
    if unique_domains > 80: score += 9
    elif unique_domains > 50: score += 5
    
    if avg_ttl < 60: score += 6
    elif avg_ttl < 300: score += 3
    
    return score

@udf(result_type=DataTypes.STRING())
def classify_severity(threat_score: int) -> str:
    """SAME as light UDF but with 100 MD5 hashes"""
    for i in range(100):
        _ = hashlib.md5(f"{threat_score}{i}".encode()).hexdigest()
    
    if threat_score >= 25:
        return 'CRITICAL'
    elif threat_score >= 15:
        return 'HIGH'
    elif threat_score >= 8:
        return 'MEDIUM'
    else:
        return 'LOW'

@udf(result_type=DataTypes.STRING())
def classify_threat_type(
    avg_ql: float, 
    total_bs: int, 
    event_count: int, 
    nxdomain: int,
    unique_domains: int
) -> str:
    """SAME as light UDF but with 100 MD5 hashes"""
    for i in range(100):
        _ = hashlib.md5(f"{avg_ql}{total_bs}{event_count}{nxdomain}{unique_domains}{i}".encode()).hexdigest()
    
    if avg_ql > 200:
        return 'DNS_TUNNELING'
    elif avg_ql < 15:
        return 'DGA_MALWARE'
    elif total_bs > 500000:
        return 'DATA_EXFILTRATION'
    elif event_count > 100:
        return 'HIGH_VOLUME_ATTACK'
    elif nxdomain > 20:
        return 'NXDOMAIN_ATTACK'
    elif unique_domains > 80:
        return 'DOMAIN_SCANNING'
    else:
        return 'NORMAL_ACTIVITY'

# ============================================================================
# SOURCE DDL - SAME AS LIGHT UDF
# ============================================================================
SOURCE_DDL = f"""
CREATE TABLE dns_source (
    event_time      TIMESTAMP(3),
    src_ip          STRING,
    dst_ip          STRING,
    query_domain    STRING,
    query_length    INT,
    response_code   INT,
    bytes_sent      INT,
    bytes_recv      INT,
    ttl             INT,
    query_type      STRING,
    WATERMARK FOR event_time AS event_time - INTERVAL '5' SECOND
) WITH (
    'connector'          = 'datagen',
    'rows-per-second'    = '{ROWS_PER_SECOND}',
    'number-of-rows'     = '{NUM_EVENTS}',
    'fields.src_ip.length'         = '15',
    'fields.dst_ip.length'         = '15',
    'fields.query_domain.length'   = '30',
    'fields.query_length.min'      = '5',
    'fields.query_length.max'      = '250',
    'fields.response_code.min'     = '0',
    'fields.response_code.max'     = '5',
    'fields.bytes_sent.min'        = '50',
    'fields.bytes_sent.max'        = '10000',
    'fields.bytes_recv.min'        = '50',
    'fields.bytes_recv.max'        = '10000',
    'fields.ttl.min'               = '0',
    'fields.ttl.max'               = '86400',
    'fields.query_type.length'     = '5'
)
"""

# ============================================================================
# SINK DDL - SAME 50 USE CASES AS LIGHT UDF
# ============================================================================
SINK_DDL = """
CREATE TABLE threat_sink (
    src_ip           STRING,
    win_start        TIMESTAMP(3),
    win_end          TIMESTAMP(3),
    event_count      BIGINT,
    unique_domains   BIGINT,
    avg_query_len    DOUBLE,
    total_bytes_sent BIGINT,
    total_bytes_recv BIGINT,
    avg_ttl          DOUBLE,
    max_query_len    INT,
    min_query_len    INT,
    nxdomain_count   BIGINT,
    
    -- 50 Use Case Flags (using UDFs for complex detection)
    uc01_tunnel_critical      BOOLEAN,
    uc02_tunnel_high          BOOLEAN,
    uc03_tunnel_medium        BOOLEAN,
    uc04_dga_suspected        BOOLEAN,
    uc05_dga_possible         BOOLEAN,
    uc06_nxdomain_storm       BOOLEAN,
    uc07_exfil_critical       BOOLEAN,
    uc08_exfil_high           BOOLEAN,
    uc09_exfil_medium         BOOLEAN,
    uc10_high_volume          BOOLEAN,
    
    uc11_beaconing_detected   BOOLEAN,
    uc12_beaconing_pattern    BOOLEAN,
    uc13_low_ttl_abuse        BOOLEAN,
    uc14_zero_ttl             BOOLEAN,
    uc15_fast_flux_detected   BOOLEAN,
    uc16_domain_generation    BOOLEAN,
    uc17_excessive_queries    BOOLEAN,
    uc18_query_length_spike   BOOLEAN,
    uc19_response_anomaly     BOOLEAN,
    uc20_bandwidth_spike      BOOLEAN,
    
    uc21_suspicious_tld       BOOLEAN,
    uc22_long_subdomain       BOOLEAN,
    uc23_numeric_domain       BOOLEAN,
    uc24_base64_pattern       BOOLEAN,
    uc25_entropy_high         BOOLEAN,
    uc26_rapid_fire           BOOLEAN,
    uc27_unique_domain_low    BOOLEAN,
    uc28_unique_domain_high   BOOLEAN,
    uc29_size_mismatch        BOOLEAN,
    uc30_payload_asymmetry    BOOLEAN,
    
    uc31_persistent_failure   BOOLEAN,
    uc32_query_repetition     BOOLEAN,
    uc33_unusual_query_type   BOOLEAN,
    uc34_mixed_query_types    BOOLEAN,
    uc35_ttl_variance_high    BOOLEAN,
    uc36_response_size_large  BOOLEAN,
    uc37_response_size_small  BOOLEAN,
    uc38_bidirectional_high   BOOLEAN,
    uc39_outbound_dominant    BOOLEAN,
    uc40_inbound_dominant     BOOLEAN,
    
    uc41_burst_pattern        BOOLEAN,
    uc42_steady_stream        BOOLEAN,
    uc43_irregular_timing     BOOLEAN,
    uc44_port_scan_dns        BOOLEAN,
    uc45_amplification        BOOLEAN,
    uc46_cache_poisoning      BOOLEAN,
    uc47_subdomain_enum       BOOLEAN,
    uc48_wildcard_abuse       BOOLEAN,
    uc49_combined_threat      BOOLEAN,
    uc50_data_staging         BOOLEAN,
    
    -- Overall Assessment (using UDFs)
    threat_score         INT,
    severity_level       STRING,
    primary_threat       STRING
) WITH ('connector' = 'blackhole')
"""

# ============================================================================
# MAIN QUERY - EXACT SAME AS LIGHT UDF BUT WITH HEAVY UDFs
# ============================================================================
DETECTION_QUERY = """
INSERT INTO threat_sink
SELECT 
    src_ip,
    TUMBLE_START(event_time, INTERVAL '30' SECOND) as win_start,
    TUMBLE_END(event_time, INTERVAL '30' SECOND) as win_end,
    COUNT(*) as event_count,
    COUNT(DISTINCT query_domain) as unique_domains,
    AVG(query_length) as avg_query_len,
    SUM(bytes_sent) as total_bytes_sent,
    SUM(bytes_recv) as total_bytes_recv,
    AVG(ttl) as avg_ttl,
    MAX(query_length) as max_query_len,
    MIN(query_length) as min_query_len,
    SUM(CASE WHEN response_code = 3 THEN 1 ELSE 0 END) as nxdomain_count,
    
    -- UC01-10: Core Threats (Pure SQL - same as light UDF)
    CAST(AVG(query_length) > 200 AS BOOLEAN) as uc01_tunnel_critical,
    CAST(AVG(query_length) BETWEEN 150 AND 200 AS BOOLEAN) as uc02_tunnel_high,
    CAST(AVG(query_length) BETWEEN 100 AND 150 AS BOOLEAN) as uc03_tunnel_medium,
    CAST(AVG(query_length) < 15 AS BOOLEAN) as uc04_dga_suspected,
    CAST(AVG(query_length) BETWEEN 15 AND 25 AS BOOLEAN) as uc05_dga_possible,
    CAST(SUM(CASE WHEN response_code = 3 THEN 1 ELSE 0 END) > 20 AS BOOLEAN) as uc06_nxdomain_storm,
    CAST(SUM(bytes_sent) > 500000 AS BOOLEAN) as uc07_exfil_critical,
    CAST(SUM(bytes_sent) BETWEEN 200000 AND 500000 AS BOOLEAN) as uc08_exfil_high,
    CAST(SUM(bytes_sent) BETWEEN 100000 AND 200000 AS BOOLEAN) as uc09_exfil_medium,
    CAST(COUNT(*) > 100 AS BOOLEAN) as uc10_high_volume,
    
    -- UC11-20: Behavioral Patterns (using HEAVY UDFs - 100 MD5 hashes each)
    detect_beaconing(COUNT(*), COUNT(DISTINCT query_domain), AVG(query_length)) as uc11_beaconing_detected,
    CAST(COUNT(*) > 50 AND COUNT(DISTINCT query_domain) < 5 AS BOOLEAN) as uc12_beaconing_pattern,
    CAST(AVG(ttl) < 60 AS BOOLEAN) as uc13_low_ttl_abuse,
    CAST(AVG(ttl) = 0 AS BOOLEAN) as uc14_zero_ttl,
    detect_fast_flux(AVG(ttl), COUNT(DISTINCT query_domain)) as uc15_fast_flux_detected,
    CAST(COUNT(DISTINCT query_domain) > 50 AS BOOLEAN) as uc16_domain_generation,
    CAST(COUNT(*) > 200 AS BOOLEAN) as uc17_excessive_queries,
    CAST(MAX(query_length) - MIN(query_length) > 150 AS BOOLEAN) as uc18_query_length_spike,
    CAST(SUM(CASE WHEN response_code > 0 THEN 1 ELSE 0 END) > COUNT(*) * 0.5 AS BOOLEAN) as uc19_response_anomaly,
    CAST(SUM(bytes_sent) + SUM(bytes_recv) > 800000 AS BOOLEAN) as uc20_bandwidth_spike,
    
    -- UC21-30: Domain Analysis (Pure SQL - same as light UDF)
    CAST(COUNT(*) > 30 AS BOOLEAN) as uc21_suspicious_tld,
    CAST(AVG(query_length) > 80 AS BOOLEAN) as uc22_long_subdomain,
    CAST(AVG(query_length) < 20 AS BOOLEAN) as uc23_numeric_domain,
    CAST(AVG(query_length) BETWEEN 60 AND 90 AS BOOLEAN) as uc24_base64_pattern,
    CAST(MAX(query_length) > 180 AS BOOLEAN) as uc25_entropy_high,
    CAST(COUNT(*) > 150 AS BOOLEAN) as uc26_rapid_fire,
    CAST(COUNT(DISTINCT query_domain) < 3 AS BOOLEAN) as uc27_unique_domain_low,
    CAST(COUNT(DISTINCT query_domain) > 80 AS BOOLEAN) as uc28_unique_domain_high,
    CAST(ABS(SUM(bytes_sent) - SUM(bytes_recv)) > 100000 AS BOOLEAN) as uc29_size_mismatch,
    CAST(SUM(bytes_sent) > SUM(bytes_recv) * 3 AS BOOLEAN) as uc30_payload_asymmetry,
    
    -- UC31-40: Response Analysis (Pure SQL - same as light UDF)
    CAST(SUM(CASE WHEN response_code = 3 THEN 1 ELSE 0 END) = COUNT(*) AS BOOLEAN) as uc31_persistent_failure,
    CAST(COUNT(*) > 100 AND COUNT(DISTINCT query_domain) = 1 AS BOOLEAN) as uc32_query_repetition,
    CAST(COUNT(*) > 50 AS BOOLEAN) as uc33_unusual_query_type,
    CAST(COUNT(*) > 70 AS BOOLEAN) as uc34_mixed_query_types,
    CAST(MAX(ttl) - MIN(ttl) > 50000 AS BOOLEAN) as uc35_ttl_variance_high,
    CAST(AVG(bytes_recv) > 8000 AS BOOLEAN) as uc36_response_size_large,
    CAST(AVG(bytes_recv) < 100 AS BOOLEAN) as uc37_response_size_small,
    CAST(SUM(bytes_sent) + SUM(bytes_recv) > 600000 AS BOOLEAN) as uc38_bidirectional_high,
    CAST(SUM(bytes_sent) > SUM(bytes_recv) * 2 AS BOOLEAN) as uc39_outbound_dominant,
    CAST(SUM(bytes_recv) > SUM(bytes_sent) * 2 AS BOOLEAN) as uc40_inbound_dominant,
    
    -- UC41-50: Advanced Patterns (Pure SQL + one HEAVY UDF)
    CAST(COUNT(*) > 80 AND AVG(query_length) > 100 AS BOOLEAN) as uc41_burst_pattern,
    CAST(COUNT(*) BETWEEN 40 AND 60 AND AVG(query_length) BETWEEN 80 AND 120 AS BOOLEAN) as uc42_steady_stream,
    CAST(MAX(query_length) > 200 AND MIN(query_length) < 20 AS BOOLEAN) as uc43_irregular_timing,
    CAST(COUNT(DISTINCT query_domain) > 100 AS BOOLEAN) as uc44_port_scan_dns,
    CAST(SUM(bytes_recv) > SUM(bytes_sent) * 5 AS BOOLEAN) as uc45_amplification,
    CAST(SUM(CASE WHEN response_code = 0 THEN 1 ELSE 0 END) > 0 AND AVG(ttl) < 100 AS BOOLEAN) as uc46_cache_poisoning,
    CAST(COUNT(DISTINCT query_domain) > 30 AND AVG(query_length) > 50 AS BOOLEAN) as uc47_subdomain_enum,
    CAST(COUNT(*) > 60 AND COUNT(DISTINCT query_domain) > 40 AS BOOLEAN) as uc48_wildcard_abuse,
    CAST(COUNT(*) > 100 AND AVG(query_length) > 150 AND SUM(bytes_sent) > 300000 AS BOOLEAN) as uc49_combined_threat,
    detect_data_staging(SUM(bytes_sent), SUM(bytes_recv)) as uc50_data_staging,
    
    -- Overall Assessment using HEAVY UDFs (100 MD5 hashes each)
    calculate_threat_score(
        AVG(query_length),
        SUM(bytes_sent),
        COUNT(*),
        SUM(CASE WHEN response_code = 3 THEN 1 ELSE 0 END),
        COUNT(DISTINCT query_domain),
        AVG(ttl)
    ) as threat_score,
    
    classify_severity(
        calculate_threat_score(
            AVG(query_length),
            SUM(bytes_sent),
            COUNT(*),
            SUM(CASE WHEN response_code = 3 THEN 1 ELSE 0 END),
            COUNT(DISTINCT query_domain),
            AVG(ttl)
        )
    ) as severity_level,
    
    classify_threat_type(
        AVG(query_length),
        SUM(bytes_sent),
        COUNT(*),
        SUM(CASE WHEN response_code = 3 THEN 1 ELSE 0 END),
        COUNT(DISTINCT query_domain)
    ) as primary_threat

FROM dns_source
GROUP BY src_ip, TUMBLE(event_time, INTERVAL '30' SECOND)
HAVING COUNT(*) > 5
"""

# ============================================================================
# MAIN
# ============================================================================
def main():
    print("\n" + "="*80)
    print("BENCHMARK 3: HEAVY UDF - 50 USE CASES (100 MD5 hashes per UDF call)")
    print("="*80)
    print(f"Events: {NUM_EVENTS:,}    Parallelism: {PARALLELISM}    Rate: {ROWS_PER_SECOND:,}/s")
    print(f"Bundle Size: {BUNDLE_SIZE:,}")
    print("\n" + "="*80)
    print("COMPARISON WITH LIGHT UDF:")
    print("="*80)
    print("SAME STRUCTURE:")
    print("  - Same 50 use cases")
    print("  - Same UDF calls (6 UDFs: beaconing, fast_flux, data_staging,")
    print("                            threat_score, severity, threat_type)")
    print("  - Same SQL for other 44 use cases")
    print("\nDIFFERENCE:")
    print("  - Light UDF: Simple logic only")
    print("  - Heavy UDF: Same logic + 100 MD5 hashes per UDF call")
    print("\nEXPECTED RESULT:")
    print("  - If Heavy >> Light: Computation overhead dominates")
    print("  - If Heavy ≈ Light:  Serialization overhead dominates")
    print("="*80 + "\n")
    
    settings = EnvironmentSettings.new_instance().in_streaming_mode().build()
    t_env = TableEnvironment.create(settings)
    config = t_env.get_config()
    
    config.set("parallelism.default", str(PARALLELISM))
    config.set("table.exec.mini-batch.enabled", "true")
    config.set("table.exec.mini-batch.allow-latency", "1s")
    config.set("table.exec.mini-batch.size", "5000")
    config.set("python.fn-execution.bundle.size", str(BUNDLE_SIZE))
    config.set("python.fn-execution.arrow.max-batch-size", "65536")
    
    # Register UDFs
    t_env.create_temporary_function("detect_beaconing", detect_beaconing)
    t_env.create_temporary_function("detect_fast_flux", detect_fast_flux)
    t_env.create_temporary_function("detect_data_staging", detect_data_staging)
    t_env.create_temporary_function("calculate_threat_score", calculate_threat_score)
    t_env.create_temporary_function("classify_severity", classify_severity)
    t_env.create_temporary_function("classify_threat_type", classify_threat_type)
    
    t_env.execute_sql(SOURCE_DDL)
    t_env.execute_sql(SINK_DDL)
    
    print("Starting HEAVY UDF benchmark (6 UDFs × 100 MD5 hashes each)...")
    start = time.time()
    
    job = t_env.execute_sql(DETECTION_QUERY)
    job.wait()
    
    elapsed = time.time() - start
    eps = NUM_EVENTS / elapsed if elapsed > 0 else 0
    
    print(f"\n{'='*80}")
    print(f"RESULTS - Heavy UDF (100 MD5 hashes per call)")
    print(f"{'='*80}")
    print(f"Total Time:        {elapsed:.2f} seconds")
    print(f"Events Processed:  {NUM_EVENTS:,}")
    print(f"Throughput:        {eps:,.0f} events/second")
    print(f"{'='*80}")
    print("\nCOMPARE WITH:")
    print(f"  Pure SQL:   ~12.5s  (7,978 eps)  - Baseline")
    print(f"  Light UDF:  ~16.5s  (6,063 eps)  - +32% slower (serialization overhead)")
    print(f"  Heavy UDF:  {elapsed:.1f}s  ({eps:,.0f} eps)")
    print(f"{'='*80}\n")

if __name__ == "__main__":
    main()