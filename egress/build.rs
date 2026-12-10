use std::process::Command;

fn git(args: &[&str]) -> String {
    let output = Command::new("git")
        .args(args)
        .output()
        .expect("Git is required to identify this build");
    assert!(output.status.success(), "build from a Git checkout");
    String::from_utf8(output.stdout)
        .expect("Git output is UTF-8")
        .trim()
        .to_owned()
}

fn main() {
    // Re-read identity on every build, including commits with unchanged source
    // and newly untracked files. A cached Git label would misidentify the ELF.
    println!(
        "cargo:rerun-if-changed={}/identity-always",
        std::env::var("OUT_DIR").unwrap()
    );
    let output = Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .expect("date is required to timestamp this build");
    assert!(output.status.success(), "build timestamp failed");
    let built_at = String::from_utf8(output.stdout).unwrap();

    // Medjed build patch (not upstream): the vendored tree is not a Git
    // checkout, so the identity can be supplied explicitly. Upstream behaviour
    // is unchanged when CAUSEWAY_GIT_COMMIT is absent.
    if let Ok(commit) = std::env::var("CAUSEWAY_GIT_COMMIT") {
        let branch = std::env::var("CAUSEWAY_GIT_BRANCH").unwrap_or_else(|_| "vendored".to_owned());
        let dirty = std::env::var("CAUSEWAY_GIT_DIRTY").as_deref() == Ok("true");
        emit(&commit, &branch, dirty, built_at.trim());
        return;
    }

    let commit = git(&["rev-parse", "HEAD"]);
    let branch = git(&["branch", "--show-current"]);
    let dirty = !git(&["status", "--porcelain=v1", "--untracked-files=normal"]).is_empty();
    emit(&commit, &branch, dirty, built_at.trim());
}

fn emit(commit: &str, branch: &str, dirty: bool, built_at: &str) {
    println!("cargo:rustc-env=CAUSEWAY_GIT_COMMIT={commit}");
    println!("cargo:rustc-env=CAUSEWAY_GIT_SHORT={}", &commit[..12]);
    println!("cargo:rustc-env=CAUSEWAY_GIT_BRANCH={branch}");
    println!("cargo:rustc-env=CAUSEWAY_GIT_DIRTY={dirty}");
    println!(
        "cargo:rustc-env=CAUSEWAY_GIT_SUFFIX={}",
        if dirty { " dirty" } else { "" }
    );
    println!("cargo:rustc-env=CAUSEWAY_BUILT_AT={built_at}");
}
