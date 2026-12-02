mod oracle;

use std::fs;
use std::path::Path;

use arbitrary::Unstructured;

const STRUCTURED_CASES: u64 = 200_000;
const SEED: u64 = 0x4e47_5f41_4249_5f31;

fn corpus() -> Vec<Vec<u8>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus/frame");
    let mut entries: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("{}: {err}", dir.display()))
        .map(|entry| entry.expect("corpus entry").path())
        .collect();
    entries.sort();
    assert!(!entries.is_empty(), "{} is empty", dir.display());
    entries
        .iter()
        .map(|path| fs::read(path).expect("corpus file"))
        .collect()
}

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[test]
fn fuzz_corpus_matches_reference() {
    for input in corpus() {
        oracle::check_input(&input);
    }
}

#[test]
fn seeded_structured_frames_match_reference() {
    let mut state = SEED;
    let mut input = vec![0u8; 1024];
    for _ in 0..STRUCTURED_CASES {
        for chunk in input.as_chunks_mut::<8>().0 {
            chunk.copy_from_slice(&splitmix(&mut state).to_le_bytes());
        }
        if let Ok(frame) = oracle::build_frame(&mut Unstructured::new(&input)) {
            oracle::check_frame(&frame);
        }
    }
}
