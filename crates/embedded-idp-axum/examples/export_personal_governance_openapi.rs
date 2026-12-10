fn main() {
    println!(
        "{}",
        serde_json::to_string_pretty(&embedded_idp_axum::openapi::personal_governance::document())
            .unwrap()
    );
}
