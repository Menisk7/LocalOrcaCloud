//! `deploy/compose.yaml` is the copy people download to run the published
//! image. It must stay the same as `compose.yaml` apart from where the image
//! comes from, and its image tag must follow the crate version.

fn without_image_source(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|l| {
            let l = l.trim_start();
            !l.starts_with("build:") && !l.starts_with("image:")
        })
        .collect()
}

#[test]
fn deploy_compose_matches_the_build_compose() {
    let build = include_str!("../compose.yaml");
    let deploy = include_str!("../deploy/compose.yaml");
    assert_eq!(without_image_source(build), without_image_source(deploy));
    assert!(!deploy.contains("build:"));
}

#[test]
fn deploy_compose_pins_this_release_series() {
    let series = format!(
        "{}.{}",
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR")
    );
    let want = format!("image: ghcr.io/menisk7/localorcacloud:{series}");
    let deploy = include_str!("../deploy/compose.yaml");
    assert!(
        deploy.lines().any(|l| l.trim() == want),
        "deploy/compose.yaml should use `{want}`"
    );
}
