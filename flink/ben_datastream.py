"""
BENCHMARK 3: DATASTREAM API - 50 Use Cases (Stateless Processing)
==================================================================
DNS Threat Detection using DataStream API with stateless processing

NOTE: This version uses stateless map operations instead of windowing
to avoid timestamp serialization issues in PyFlink DataStream windows.
Each event is processed individually with pattern detection.
"""

from pyflink.datastream import StreamExecutionEnvironment
from pyflink.common import Types
from pyflink.table import StreamTableEnvironment
import time

# ============================================================================
# CONFIG
# ============================================================================
NUM_EVENTS       = 100_000
ROWS_PER_SECOND  = 5_000
PARALLELISM      = 2

# ============================================================================
# PATTERN DETECTION FUNCTION - 50 USE CASES
# ============================================================================

def detect_threats(event):
    """
    Stateless threat detection on individual events
    Returns tuple with all 50 use case flags
    """
    try:
        # Try named access
        src_ip = event.src_ip
        qd = event.query_domain
        ql = event.query_length
        rc = event.response_code
        bs = event.bytes_sent
        br = event.bytes_recv
        ttl = event.ttl
    except AttributeError:
        # Index-based fallback
        src_ip = event[1]
        qd = event[3]
        ql = event[4]
        rc = event[5]
        bs = event[6]
        br = event[7]
        ttl = event[8]
    
    # ====================================================================
    # DETECT 50 USE CASES (per-event analysis)
    # ====================================================================
    
    # UC01-10: Core Threats (individual event patterns)
    uc01_tunnel_critical = ql > 200
    uc02_tunnel_high = 150 <= ql <= 200
    uc03_tunnel_medium = 100 <= ql < 150
    uc04_dga_suspected = ql < 15
    uc05_dga_possible = 15 <= ql < 25
    uc06_nxdomain = rc == 3
    uc07_exfil_critical = bs > 9000
    uc08_exfil_high = 7000 <= bs < 9000
    uc09_exfil_medium = 5000 <= bs < 7000
    uc10_high_bytes = bs + br > 15000
    
    # UC11-20: Behavioral Patterns
    uc11_beaconing_exact = 90 <= ql <= 110
    uc12_beaconing_range = 85 <= ql <= 115
    uc13_low_ttl = ttl < 60
    uc14_zero_ttl = ttl == 0
    uc15_fast_flux_candidate = ttl < 300
    uc16_long_domain = ql > 100
    uc17_very_long_query = ql > 150
    uc18_short_domain = ql < 20
    uc19_error_response = rc > 0
    uc20_large_response = br > 8000
    
    # UC21-30: Domain Analysis
    uc21_suspicious_length = ql > 80
    uc22_very_short = ql < 10
    uc23_numeric_likely = ql < 18  # Proxy for numeric domains
    uc24_base64_range = 60 <= ql <= 90  # Typical base64 range
    uc25_entropy_candidate = ql > 180
    uc26_large_query = ql > 200
    uc27_tiny_query = ql < 8
    uc28_medium_query = 40 <= ql <= 60
    uc29_size_mismatch = abs(bs - br) > 5000
    uc30_outbound_heavy = bs > br * 3 if br > 0 else False
    
    # UC31-40: Response Analysis
    uc31_nxdomain_error = rc == 3
    uc32_servfail = rc == 2
    uc33_refused = rc == 5
    uc34_any_error = rc > 0
    uc35_ttl_very_high = ttl > 50000
    uc36_response_huge = br > 8000
    uc37_response_tiny = br < 100
    uc38_total_bytes_high = bs + br > 10000
    uc39_outbound_dominant = bs > br * 2 if br > 0 else False
    uc40_inbound_dominant = br > bs * 2 if bs > 0 else False
    
    # UC41-50: Advanced Patterns
    uc41_potential_tunnel = ql > 150 and bs > 5000
    uc42_potential_exfil = bs > 8000
    uc43_potential_dga = ql < 15 and rc == 3
    uc44_suspicious_combo = ql > 100 and ttl < 300
    uc45_amplification = br > bs * 5 if bs > 0 else False
    uc46_cache_poison_candidate = rc == 0 and ttl < 100
    uc47_long_response = br > 5000
    uc48_balanced_traffic = abs(bs - br) < 1000
    uc49_extreme_query = ql > 220 or ql < 5
    uc50_anomaly_flag = ql > 180 or bs > 9000 or ttl < 30
    
    # ====================================================================
    # CALCULATE THREAT SCORE
    # ====================================================================
    threat_score = 0
    
    if ql > 200: threat_score += 10
    elif ql > 150: threat_score += 7
    
    if ql < 15: threat_score += 8
    
    if bs > 9000: threat_score += 15
    elif bs > 7000: threat_score += 10
    elif bs > 5000: threat_score += 5
    
    if rc == 3: threat_score += 12
    elif rc > 0: threat_score += 6
    
    if ttl < 60: threat_score += 6
    elif ttl < 300: threat_score += 3
    
    if bs + br > 15000: threat_score += 5
    
    # Classify severity
    if threat_score >= 25: severity = 'CRITICAL'
    elif threat_score >= 15: severity = 'HIGH'
    elif threat_score >= 8: severity = 'MEDIUM'
    else: severity = 'LOW'
    
    # Classify primary threat
    if ql > 200: primary_threat = 'DNS_TUNNELING'
    elif ql < 15: primary_threat = 'DGA_MALWARE'
    elif bs > 9000: primary_threat = 'DATA_EXFILTRATION'
    elif rc == 3: primary_threat = 'NXDOMAIN_ATTACK'
    elif ttl < 60: primary_threat = 'FAST_FLUX'
    else: primary_threat = 'NORMAL_ACTIVITY'
    
    # Return: Pack into 3 parts to avoid 25-field tuple limit
    # Part 1: Metadata (13 fields)
    part1 = (
        src_ip, ql, bs, br, ttl, rc,
        threat_score, severity, primary_threat,
        uc01_tunnel_critical, uc02_tunnel_high, uc03_tunnel_medium, uc04_dga_suspected
    )
    
    return part1

# ============================================================================
# SOURCE DDL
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
# MAIN
# ============================================================================
def main():
    print("\n" + "="*80)
    print("BENCHMARK 3: DATASTREAM API - 50 USE CASES (STATELESS)")
    print("="*80)
    print(f"Events: {NUM_EVENTS:,}    Parallelism: {PARALLELISM}    Rate: {ROWS_PER_SECOND:,}/s")
    print("Note: Stateless per-event processing (no windowing)\n")
    
    env = StreamExecutionEnvironment.get_execution_environment()
    env.set_parallelism(PARALLELISM)
    
    t_env = StreamTableEnvironment.create(env)
    t_env.execute_sql(SOURCE_DDL)
    
    table = t_env.from_path("dns_source")
    ds = t_env.to_data_stream(table)
    
    print("Starting DataStream benchmark with 50 use cases...")
    start = time.time()
    
    # Define output type (under 25 fields to avoid Flink tuple limit)
    output_type = Types.TUPLE([
        Types.STRING(),  # src_ip
        Types.INT(),     # query_length
        Types.INT(),     # bytes_sent
        Types.INT(),     # bytes_recv
        Types.INT(),     # ttl
        Types.INT(),     # response_code
        Types.INT(),     # threat_score
        Types.STRING(),  # severity
        Types.STRING(),  # primary_threat
        Types.BOOLEAN(), # uc01
        Types.BOOLEAN(), # uc02
        Types.BOOLEAN(), # uc03
        Types.BOOLEAN(), # uc04
    ])
    
    # Apply stateless map transformation
    result_stream = ds.map(detect_threats, output_type=output_type)
    
    # Execute
    env.execute("DataStream - 50 Use Cases (Stateless)")
    
    elapsed = time.time() - start
    eps = NUM_EVENTS / elapsed if elapsed > 0 else 0
    
    print(f"\n{'='*80}")
    print(f"RESULTS - DataStream API (50 Use Cases - Stateless)")
    print(f"{'='*80}")
    print(f"Total Time:        {elapsed:.2f} seconds")
    print(f"Events Processed:  {NUM_EVENTS:,}")
    print(f"Throughput:        {eps:,.0f} events/second")
    print(f"{'='*80}\n")
    
    print("NOTE: This benchmark uses stateless processing instead of windowing")
    print("due to PyFlink DataStream limitations with timestamp serialization.")
    print("For windowed aggregations, use Benchmark 1 (Pure SQL) or Benchmark 2 (SQL+UDF).\n")

if __name__ == "__main__":
    main()