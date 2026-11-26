fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/kevin/v1/daemon.proto");
    println!("cargo:rerun-if-changed=proto/kevin/v1/agent.proto");

    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(
            &["proto/kevin/v1/daemon.proto", "proto/kevin/v1/agent.proto"],
            &["proto"],
        )?;

    Ok(())
}
