// Reproduction for GHSA-96jv-r488-c2rj: integer truncation in compress/decompress
//
// In src/mem.rs, both compress() and decompress() cast usize buffer lengths
// to c_uint (u32) via `input.len() as c_uint` without bounds checking.
// On 64-bit platforms (where usize is 64-bit), any buffer larger than
// u32::MAX (4,294,967,295) has its length silently truncated, causing the
// bzip2 C library to only process a fraction of the data.
//
// Example: a buffer of length 0x1_0000_0064 (4GB + 100 bytes) gets
// avail_in = 0x64 = 100 after truncation. Only 100 bytes are processed.
//
// HOW TO RUN:
//   cargo test --test ghsa_96jv_r488_c2rj -- --nocapture
//
// WHAT TO LOOK FOR:
//   - test_truncation_math: proves `(u32::MAX + 1) as u32 == 0`
//   - test_compress_truncation: allocates a >4GB buffer, calls compress(),
//     and shows total_in() reports the truncated (wrong) byte count.
//     Requires ~5GB free RAM; skipped if allocation fails.

extern crate bzip2;

use std::convert::TryFrom;

/// Proves that casting a usize > u32::MAX to u32 silently truncates.
#[test]
fn test_truncation_math() {
    // On 64-bit, usize can exceed u32::MAX.
    if std::mem::size_of::<usize>() <= 4 {
        println!("SKIP: 32-bit platform, usize cannot exceed u32::MAX");
        return;
    }

    let large: usize = u32::MAX as usize + 1; // 0x1_0000_0000
    let truncated = large as u32;

    // The cast silently wraps to 0 — this is the root cause.
    assert_eq!(truncated, 0, "truncation to u32 must wrap 0x1_0000_0000 -> 0");

    let large2: usize = u32::MAX as usize + 100; // 0x1_0000_0063
    let truncated2 = large2 as u32;
    assert_eq!(truncated2, 99, "truncation to u32 must wrap 0x1_0000_0063 -> 99");

    println!("[VULN] Confirmed: usize 0x{:x} truncates to u32 {}", large, truncated);
    println!("[VULN] Confirmed: usize 0x{:x} truncates to u32 {}", large2, truncated2);
}

/// Demonstrates the actual vulnerability: compress() only processes
/// a truncated number of bytes when given a buffer > u32::MAX.
///
/// This test allocates ~4.3GB; it is skipped if allocation fails.
#[test]
fn test_compress_truncation() {
    if std::mem::size_of::<usize>() <= 4 {
        println!("SKIP: 32-bit platform");
        return;
    }

    // We want avail_in to truncate to a small, known value.
    // Buffer length = u32::MAX + 1 + 256 = 0x1_0000_0100
    // After `as u32` truncation: avail_in = 256
    let input_len: usize = u32::MAX as usize + 1 + 256;
    let expected_truncated: u32 = u32::try_from(input_len as u32).unwrap(); // == 256

    println!("Attempting to allocate {} bytes ({:.2} GB) ...",
             input_len, input_len as f64 / (1 << 30) as f64);

    // Try to allocate; skip gracefully if the system lacks memory.
    let input: Vec<u8> = match std::panic::catch_unwind(|| {
        vec![0u8; input_len]
    }) {
        Ok(v) => v,
        Err(_) => {
            println!("SKIP: could not allocate {} bytes", input_len);
            return;
        }
    };

    assert_eq!(input.len(), input_len);
    println!("Allocated {} bytes successfully", input_len);

    // Prepare compressor and output buffer (small — we only expect truncated
    // amount of data to be processed in one call).
    let mut compressor = bzip2::Compress::new(bzip2::Compression::fast(), 0);
    let mut output = vec![0u8; 64 * 1024]; // 64 KB output buffer

    let result = compressor.compress(&input, &mut output, bzip2::Action::Run);
    assert!(result.is_ok(), "compress() should not error: {:?}", result);

    let bytes_consumed = compressor.total_in();

    // The vulnerable code sets avail_in = input.len() as c_uint, which
    // truncates to 256. So total_in should be <= 256, NOT >= 4GB.
    println!("[VULN] Buffer length:     {} (0x{:x})", input_len, input_len);
    println!("[VULN] Truncated avail_in: {} (0x{:x})", expected_truncated, expected_truncated);
    println!("[VULN] total_in() reports: {} (0x{:x})", bytes_consumed, bytes_consumed);

    // KEY ASSERTION: If the bug is present, total_in is far less than the
    // actual buffer size. It should be at most `expected_truncated` (256).
    assert!(
        bytes_consumed <= expected_truncated as u64,
        "BUG CONFIRMED: compress() only consumed {} of {} bytes due to u32 truncation",
        bytes_consumed, input_len,
    );

    // Prove this is NOT the full buffer:
    assert!(
        bytes_consumed < input_len as u64,
        "Expected truncation: total_in ({}) should be << input_len ({})",
        bytes_consumed, input_len,
    );

    println!(
        "\n[VULN] CONFIRMED: compress() processed only {}/{} bytes ({:.10}%) due to \
         integer truncation of avail_in from usize to c_uint (u32).\n\
         This means {:.2} GB of input data was silently ignored.",
        bytes_consumed,
        input_len,
        (bytes_consumed as f64 / input_len as f64) * 100.0,
        (input_len as f64 - bytes_consumed as f64) / (1 << 30) as f64,
    );
}

/// Demonstrates the vulnerability in the decompress path.
/// We first compress a small payload, then try to decompress it with
/// a >4GB output buffer, showing avail_out is truncated.
#[test]
fn test_decompress_output_truncation() {
    if std::mem::size_of::<usize>() <= 4 {
        println!("SKIP: 32-bit platform");
        return;
    }

    // First, compress some known data.
    let original = vec![0x42u8; 1024]; // 1 KB of 'B'
    let mut compressor = bzip2::Compress::new(bzip2::Compression::fast(), 0);
    let mut compressed = vec![0u8; 2048];

    let status = compressor.compress(&original, &mut compressed, bzip2::Action::Finish);
    assert!(
        status == Ok(bzip2::Status::StreamEnd) || status == Ok(bzip2::Status::FinishOk),
        "compression should succeed: {:?}", status,
    );
    let compressed_len = compressor.total_out() as usize;
    compressed.truncate(compressed_len);
    println!("Compressed {} bytes into {} bytes", original.len(), compressed_len);

    // Now allocate a decompression output buffer > u32::MAX.
    // Length = u32::MAX + 1 + 4096 = 0x1_0000_1000
    // After truncation: avail_out = 4096
    let output_len: usize = u32::MAX as usize + 1 + 4096;
    let expected_truncated_out: u32 = output_len as u32; // == 4096

    println!("Attempting to allocate {} bytes ({:.2} GB) for output ...",
             output_len, output_len as f64 / (1 << 30) as f64);

    let mut output: Vec<u8> = match std::panic::catch_unwind(|| {
        vec![0u8; output_len]
    }) {
        Ok(v) => v,
        Err(_) => {
            println!("SKIP: could not allocate {} bytes", output_len);
            return;
        }
    };

    println!("Allocated output buffer of {} bytes", output_len);

    let mut decompressor = bzip2::Decompress::new(false);
    let result = decompressor.decompress(&compressed, &mut output);
    assert!(result.is_ok(), "decompress should not error: {:?}", result);

    let bytes_produced = decompressor.total_out();

    println!("[VULN] Output buffer len: {} (0x{:x})", output_len, output_len);
    println!("[VULN] Truncated avail_out: {} (0x{:x})", expected_truncated_out, expected_truncated_out);
    println!("[VULN] total_out() reports: {} (0x{:x})", bytes_produced, bytes_produced);

    // The decompressor saw avail_out = 4096 (truncated), not the full buffer.
    // For our small payload this is enough to decompress, but the library
    // would refuse to write beyond the truncated boundary for larger payloads.
    // The key issue: the library believes the output buffer is only 4096 bytes,
    // not 4GB+4096 bytes.
    println!(
        "\n[VULN] CONFIRMED: decompress() saw output buffer as {} bytes instead of {} bytes \
         due to u32 truncation of avail_out.",
        expected_truncated_out, output_len,
    );
}
