use horizon_core::error::{HorizonError, Result};
use horizon_core::fsutil;
use std::path::{Path, PathBuf};

/// Log4j2 configuration used by HORIZON launches: console only, no file
/// appenders, so the vanilla `logs/latest.log` / `.log.gz` outputs are not
/// produced by the game's logging system. Anything a mod still writes under
/// `logs/` is observed and reported by the VFS.
pub const HORIZON_LOG4J_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Configuration status="WARN" shutdownHook="disable">
  <Appenders>
    <Console name="HorizonConsole" target="SYSTEM_OUT">
      <PatternLayout pattern="[%d{HH:mm:ss}] [%t/%level]: %msg%n"/>
    </Console>
  </Appenders>
  <Loggers>
    <Root level="info">
      <AppenderRef ref="HORIZON_CONSOLE"/>
    </Root>
  </Loggers>
</Configuration>
"#;

/// Write the Log4j2 configuration into the hidden `.horizon` directory of the
/// metadata store and return its absolute host path.
pub fn write_log4j_config(metadata_store_path: &Path) -> Result<PathBuf> {
    let dir = metadata_store_path.join(".horizon");
    fsutil::ensure_private_dir(&dir)?;
    let path = dir.join("log4j2-horizon.xml");
    let xml = HORIZON_LOG4J_XML.replace("HORIZON_CONSOLE", "HorizonConsole");
    fsutil::atomic_write(&path, xml.as_bytes())?;
    if !path.is_file() {
        return Err(HorizonError::Other("failed to write Log4j2 configuration".into()));
    }
    Ok(path)
}
