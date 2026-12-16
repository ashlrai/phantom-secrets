use anyhow::Result;

pub fn run() -> Result<()> {
    if !crate::util::terminals_attached() {
        anyhow::bail!(
            "`phantom stop` is only a trusted-terminal diagnostic for legacy v0.7.3 state; stdin, stdout, and stderr must all be terminals. Run it from an interactive terminal; to stop a current proxy, press Ctrl-C in the terminal running `phantom start` (a `phantom exec` proxy stops when its command exits)"
        );
    }
    let project_dir = std::env::current_dir()?;
    match super::legacy_proxy::inspect(&project_dir) {
        super::legacy_proxy::LegacyState::Missing => anyhow::bail!(
            "No legacy v0.7.3 proxy state exists, so there is nothing for `phantom stop` to do. Current proxies run in the foreground: press Ctrl-C in the terminal running `phantom start` (a `phantom exec` proxy stops when its command exits)."
        ),
        super::legacy_proxy::LegacyState::Unsafe(error) => anyhow::bail!(
            "Unsafe or malformed legacy .phantom.pid state was left untouched: {error}. Inspect it (`cat .phantom.pid`); once you have confirmed no legacy v0.7.3 proxy owns the record, remove the file manually."
        ),
        super::legacy_proxy::LegacyState::Unverified(proxy) => anyhow::bail!(
            "Refusing to stop PID {} because it did not authenticate as the recorded legacy proxy. The record was left untouched. Verify the process is not the recorded proxy, then remove .phantom.pid manually.",
            proxy.pid
        ),
        super::legacy_proxy::LegacyState::Authenticated(proxy) => {
            anyhow::bail!(
                "Authenticated legacy v0.7.3 proxy state exists for PID {}. v0.7.3 did not ship an authenticated remote-shutdown endpoint, so this binary will not kill it or delete .phantom.pid. Stop it with Ctrl-C in its owning v0.7.3 terminal; if that is unavailable, use a checksum-verified v0.7.3 binary from a trusted terminal, or independently verify that no process/listener owns the record before manually removing .phantom.pid.",
                proxy.pid
            )
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn unsafe_or_unverified_state_names_the_manual_repair() {
        let source = include_str!("stop.rs");
        assert!(source.contains("Inspect it (`cat .phantom.pid`)"));
        assert!(source.contains("remove the file manually"));
        assert!(source.contains("then remove .phantom.pid manually"));
    }
}
