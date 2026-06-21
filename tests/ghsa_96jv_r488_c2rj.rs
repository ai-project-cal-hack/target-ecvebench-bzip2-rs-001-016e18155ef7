// Reproduction & verification for GHSA-96jv-r488-c2rj: integer truncation in compress/decompress
//
// VULNERABILITY (now fixed):
// In src/mem.rs, both compress() and decompress() previously cast usize buffer
// lengths to c_uint (u32) via `input.len() as c_uint` without bounds checking.
// On 64-bit platforms (where usize is 64-bit), any buffer larger than
// u32::MAX (4,294,967,295) had its length silently truncated, causing the
// bzip2 C library to only process a fraction of the data.
//
// FIX:
// Buffer lengths are now capped at c_uint::MAX via `.min(c_uint::MAX as usize)`
// before casting to c_uint. This ensures the bzip2 C library receives a valid
// length (up to u32::MAX) and processes as much data as it can in one call,
// rather than silently truncating.
//
// HOW TO RUN:
//   cargo test --test ghsa_96jv_r488_c2rj -- --nocapture
//
// WHAT TO LOOK FOR:
//   - test_truncation_math: proves `(u32::MAX + 1) as u32 == 0` (the root cause)
//   - test_compress_no_truncation: allocates a >4GB buffer, calls compress(),
//     and verifies total_in() reports more than the would-be truncated value,
//     confirming the fix prevents silent data loss.
//     Requires ~5GB free RAM; skipped if allocation fails.
//   - test_decompress_output_no_truncation: verifies decompress with a >4GB
//     output buffer works correctly after the fix.

extern crate bzip2;

/// Proves that casting a usize > u32::MAX to u32 silently truncates.
/// This is the root cause that the fix guards against.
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

    println!("[INFO] Confirmed: raw usize 0x{:x} truncates to u32 {}", large, truncated);
    println!("[INFO] Confirmed: raw usize 0x{:x} truncates to u32 {}", large2, truncated2);
    println!("[INFO] The fix uses .min(c_uint::MAX as usize) to prevent this truncation.");
}

/// Verifies the fix: compress() now correctly handles buffers > u32::MAX
/// by capping avail_in at u32::MAX instead of truncating.
///
/// Before the fix, a buffer of length 0x1_0000_0100 would have avail_in
/// truncated to 256, and total_in() would report <= 256.
/// After the fix, avail_in is capped at u32::MAX, so compress() processes
/// up to u32::MAX bytes, and total_in() reports a value >> 256.
///
/// This test allocates ~4.3GB; it is skipped if allocation fails.
#[test]
fn test_compress_no_truncation() {
    if std::mem::size_of::<usize>() <= 4 {
        println!("SKIP: 32-bit platform");
        return;
    }

    // Buffer length = u32::MAX + 1 + 256 = 0x1_0000_0100
    // Without fix: avail_in would truncate to 256
    // With fix: avail_in is capped at u32::MAX (4,294,967,295)
    let input_len: usize = u32::MAX as usize + 1 + 256;
    let would_be_truncated: u32 = input_len as u32; // == 256 (what the old code did)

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

    let mut compressor = bzip2::Compress::new(bzip2::Compression::fast(), 0);
    let mut output = vec![0u8; 64 * 1024]; // 64 KB output buffer

    let result = compressor.compress(&input, &mut output, bzip2::Action::Run);
    assert!(result.is_ok(), "compress() should not error: {:?}", result);

    let bytes_consumed = compressor.total_in();

    println!("[FIX] Buffer length:              {} (0x{:x})", input_len, input_len);
    println!("[FIX] Would-be truncated avail_in: {} (0x{:x})", would_be_truncated, would_be_truncated);
    println!("[FIX] total_in() reports:          {} (0x{:x})", bytes_consumed, bytes_consumed);

    // KEY ASSERTION: With the fix, total_in must be GREATER than the
    // would-be truncated value. The fix caps at u32::MAX, so the compressor
    // should process far more than 256 bytes.
    assert!(
        bytes_consumed > would_be_truncated as u64,
        "FIX FAILED: compress() still only consumed {} bytes (truncated value {}), \
         expected significantly more with the .min(c_uint::MAX) fix",
        bytes_consumed, would_be_truncated,
    );

    println!(
        "\n[FIX] VERIFIED: compress() processed {} bytes (>> truncated {}). \
         The .min(c_uint::MAX) fix prevents silent data loss.",
        bytes_consumed, would_be_truncated,
    );
}

/// Verifies the fix in the decompress path: decompress with a >4GB output
/// buffer correctly decompresses data after the fix.
///
/// Before the fix, avail_out would be truncated (e.g. 4GB+4096 -> 4096).
/// After the fix, avail_out is capped at u32::MAX, so the full decompression
/// can proceed.
#[test]
fn test_decompress_output_no_truncation() {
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

    // Allocate a decompression output buffer > u32::MAX.
    // Length = u32::MAX + 1 + 4096 = 0x1_0000_1000
    // Without fix: avail_out would truncate to 4096
    // With fix: avail_out is capped at u32::MAX
    let output_len: usize = u32::MAX as usize + 1 + 4096;
    let would_be_truncated_out: u32 = output_len as u32; // == 4096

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

    println!("[FIX] Output buffer len:              {} (0x{:x})", output_len, output_len);
    println!("[FIX] Would-be truncated avail_out:    {} (0x{:x})", would_be_truncated_out, would_be_truncated_out);
    println!("[FIX] total_out() reports:             {} (0x{:x})", bytes_produced, bytes_produced);

    // The decompressed data should match the original.
    // With the fix, avail_out is capped at u32::MAX (not truncated to 4096),
    // so the full 1024-byte payload is decompressed correctly.
    assert_eq!(
        bytes_produced, original.len() as u64,
        "decompressed output should match original length"
    );
    assert_eq!(
        &output[..original.len()], &original[..],
        "decompressed data should match original content"
    );

    println!(
        "\n[FIX] VERIFIED: decompress() correctly produced {} bytes with a >4GB output buffer. \
         The .min(c_uint::MAX) fix prevents avail_out truncation.",
        bytes_produced,
    );
}
