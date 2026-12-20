fn main() {
    println!("cargo::rerun-if-changed=rsc/inja.ico");
    println!("cargo::rerun-if-changed=rsc/inja.manifest");

    winresource::WindowsResource::new()
        .set_icon("rsc/inja.ico")
        .set_manifest_file("rsc/inja.manifest")
        .compile()
        .unwrap()
}
