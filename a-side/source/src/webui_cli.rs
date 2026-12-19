//! One-shot commands invoked by the module WebUI.
//!
//! The WebUI runs these as root through the module's `ommega-inject` binary
//! (`template/ommega-cli.sh` resolves the ABI for manual use).  Every command
//! must be handled before the injector bootstrap, otherwise the binary would
//! start a daemon or hide itself instead of printing a result.

use anyhow::{bail, Result};

use crate::{local_rkp, local_rkp_artifacts};

pub fn try_run() -> Option<i32> {
    let mut args = std::env::args().skip(1);
    let command = args.next()?;
    let result = match command.as_str() {
        "--webui-rkp-status" => no_args(&mut args).and_then(|()| local_rkp::status()),
        "--webui-rkp-issue" => issue_rkp(&mut args),
        "--webui-rkp-list" => no_args(&mut args).and_then(|()| local_rkp_artifacts::list_json()),
        "--webui-rkp-import" => import_rkp(&mut args),
        "--webui-rkp-remove" => remove_rkp(&mut args),
        "--rkp-native-worker" => worker_rkp(&mut args),
        _ => return None,
    };
    match result {
        Ok(text) => {
            if !text.is_empty() {
                println!("{text}");
            }
            Some(0)
        }
        Err(error) => {
            eprintln!("{error:#}");
            Some(1)
        }
    }
}

fn require_root() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("this command requires root");
    }
    Ok(())
}

fn no_args(args: &mut impl Iterator<Item = String>) -> Result<()> {
    require_root()?;
    if args.next().is_some() {
        bail!("this command does not accept arguments");
    }
    Ok(())
}

fn issue_rkp(args: &mut impl Iterator<Item = String>) -> Result<String> {
    require_root()?;
    if args.next().as_deref() != Some("--confirm-issuance") {
        bail!("RKP issuance requires --confirm-issuance");
    }
    let options = local_rkp::IssueOptions::parse(args.by_ref())?;
    local_rkp::issue(options)
}

fn import_rkp(args: &mut impl Iterator<Item = String>) -> Result<String> {
    require_root()?;
    let id = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("RKP import requires an artifact ID"))?;
    if args.next().as_deref() != Some("--confirm-replace") || args.next().is_some() {
        bail!("RKP import requires --confirm-replace");
    }
    local_rkp_artifacts::import(&id)?;
    Ok("rkp_imported".to_string())
}

fn remove_rkp(args: &mut impl Iterator<Item = String>) -> Result<String> {
    require_root()?;
    let id = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("RKP removal requires an artifact ID"))?;
    if args.next().as_deref() != Some("--confirm-remove") || args.next().is_some() {
        bail!("RKP removal requires --confirm-remove");
    }
    local_rkp_artifacts::remove(&id)?;
    Ok("rkp_removed".to_string())
}

fn worker_rkp(args: &mut impl Iterator<Item = String>) -> Result<String> {
    require_root()?;
    let directory = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("RKP worker requires its exchange directory"))?;
    if args.next().is_some() {
        bail!("RKP worker accepts one directory");
    }
    local_rkp::worker(&directory)?;
    Ok(String::new())
}
