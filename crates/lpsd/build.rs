#![forbid(unsafe_code)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/lps.proto");
    tonic_prost_build::configure()
        .type_attribute(".", "#[derive(serde::Serialize, serde::Deserialize)]")
        .field_attribute("lps.v1.InvokeRequest.approval_id", "#[serde(default)]")
        .field_attribute("lps.v1.AgentSpec.level", "#[serde(default)]")
        .compile_protos(&["proto/lps.proto"], &["proto"])?;
    Ok(())
}
