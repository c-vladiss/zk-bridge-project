// Load-only diagnostic — mirrors the relayer's startup EXACTLY.
//
// The relayer is stuck/heavy in `SonobeChainProver::load` at boot, but the
// circuits-crate `load_params_roundtrip` test (which generates, drops, then
// loads) peaks at only ~18 GB. The remaining difference is the BUILD: this
// test lives in the `relayer` crate, so it links `circuits` with the exact
// same feature unification the relayer binary uses. It does nothing but
// deserialize the on-disk params and build a prover by LOADING — no generate.
//
// Measure peak RSS:
//   PARAMS_DIR=$PWD/params /usr/bin/time -v \
//     cargo test -p relayer --release --test load_only -- \
//       --ignored --nocapture load_only_from_dir
use circuits::ethereum::chain::{BlockHeaderCircuit, GenesisHeader};
use circuits::ethereum::event::EthEventCircuit;
use circuits::ethereum::poseidon_config;
use circuits::ethereum::prover::SonobeChainProver;
use std::path::PathBuf;
use std::time::Instant;

#[test]
#[ignore]
fn load_only_from_dir() {
    let dir = std::env::var("PARAMS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("params"));
    assert!(
        SonobeChainProver::params_present(&dir),
        "params dir incomplete: {}",
        dir.display()
    );

    let config = poseidon_config();
    let genesis = GenesisHeader::default();
    let chain = BlockHeaderCircuit::new(config.clone(), genesis);
    let event = EthEventCircuit::new(config);

    let t = Instant::now();
    let _p = SonobeChainProver::load(chain, event, &dir)
        .expect("load prover from on-disk params");
    eprintln!("[load-only] load() ok in {:?}", t.elapsed());
}
