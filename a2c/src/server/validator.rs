//! The challenge validators `[challenges]` enables.

use a2c_challenge::{BuildError, CombinedValidator, Dns01Validator, Http01Validator};

use crate::config::ChallengesConfig;

/// A validator for each enabled challenge type.
pub fn build(config: &ChallengesConfig) -> Result<CombinedValidator, BuildError> {
    let mut validator = CombinedValidator::new();

    let http01 = &config.http01;
    if http01.enabled {
        let mut builder = Http01Validator::builder();
        if let Some(port) = http01.port {
            builder = builder.port(port);
        }
        if let Some(timeout) = http01.timeout {
            builder = builder.timeout(timeout);
        }
        validator = validator.http01(builder.build()?);
    }

    let dns01 = &config.dns01;
    if dns01.enabled {
        let mut builder = Dns01Validator::builder();
        if let Some(name_servers) = &dns01.name_servers {
            builder = builder.name_servers(name_servers.iter().copied());
        }
        if let Some(timeout) = dns01.timeout {
            builder = builder.timeout(timeout);
        }
        validator = validator.dns01(builder.build()?);
    }

    Ok(validator)
}
