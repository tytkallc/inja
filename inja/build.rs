fn main() {
    println!("cargo::rerun-if-changed=rsc/inja.rc");
    println!("cargo::rerun-if-changed=rsc/inja.ico");
    println!("cargo::rerun-if-changed=rsc/inja.manifest");
    embed_resource::compile("rsc/inja.rc", embed_resource::NONE)
        .manifest_optional()
        .unwrap();
}