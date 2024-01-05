fn main() {
    let c_files = [
        "src/libfuse/fuse.c",
        "src/libfuse/fuse_opt.c",
        "src/libfuse/fuse_log.c",
        "src/libfuse/subdir.c",
        "src/libfuse/buffer.c",
        "src/libfuse/drivers/hello_ll.c",
        "src/libfuse/drivers/sshfs/sshfs.c",
        "src/libfuse/drivers/sshfs/cache.c",
        "src/libfuse/drivers/archivemount/archivemount.c",
    ];

    let glib = pkg_config::probe_library("glib-2.0").unwrap();
    let archive = pkg_config::probe_library("libarchive").unwrap();

    for file in c_files {
        let target = file.replace('/', "_").replace(".c", "");

        println!("cargo:rerun-if-changed={file}");
        let mut build = cc::Build::new();
        build
            .file(file)
            .define("_FILE_OFFSET_BITS", "64")
            .define("FUSE_USE_VERSION", "37")
            .include("src/libfuse/include")
            .flag("-Wno-implicit-fallthrough")
            .flag("-Wno-sign-compare")
            .flag("-Wno-use-after-free")
            .flag("-Wno-unused-but-set-variable")
            .flag("-Wno-unused-parameter")
            .flag("-Wno-unused-function")
            .flag("-Wno-unused-variable");
        for include in &glib.include_paths {
            build.include(include);
        }
        build.compile(&target);
    }

    for lib in glib.libs {
        println!("cargo:rustc-link-lib={lib}");
    }
    for lib in archive.libs {
        println!("cargo:rustc-link-lib={lib}");
    }
}
