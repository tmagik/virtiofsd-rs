// Copyright 2021 Red Hat, Inc. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

fn main() {
    let temp_dir = tempdir::TempDir::new("virtiofsd-rs-build-").unwrap();
    let cwd = std::env::current_dir().unwrap();

    // Auto-detection of `statx()` (unless force-enabled or force-disabled)
    if std::env::var("CARGO_FEATURE_ENABLE_STATX").is_err()
        && std::env::var("CARGO_FEATURE_DISABLE_STATX").is_err()
    {
        let mut cc_cmd = cc::Build::new().get_compiler().to_command();

        // Unfortunately, we have to run the actual command manually, because
        // the cc crate provides no way to link something, so we will just have
        // to hope that this syntax works ("$input" -o "$output").
        let result = cc_cmd
            .arg(cwd.join("build.rs-files").join("statx.c"))
            .arg("-o")
            .arg(temp_dir.path().join("statx-check"))
            .status();

        if result.map(|s| s.success()).unwrap_or(false) {
            println!("cargo:rustc-cfg=feature=\"enable-statx\"");
        } else {
            println!("cargo:rustc-cfg=feature=\"disable-statx\"");
        }
    }
}
