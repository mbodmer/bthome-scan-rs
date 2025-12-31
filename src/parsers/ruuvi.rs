use ruuvi_decoders::RuuviData;
use serde::Serialize;
use std::fmt;

#[derive(Debug, Clone, Serialize)]
pub struct RuuviPacket(pub RuuviData);

impl fmt::Display for RuuviPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ruuvi:")?;

        match &self.0 {
            RuuviData::V5(data) => {
                if let Some(temp) = data.temperature {
                    write!(f, "  Temperature: {:.2}°C", temp)?;
                }
                if let Some(humidity) = data.humidity {
                    write!(f, "  Humidity: {:.2}%", humidity)?;
                }
                if let Some(pressure) = data.pressure {
                    write!(f, "  Pressure: {} Pa", pressure)?;
                }
                if let Some(battery) = data.battery_voltage {
                    write!(f, "  Battery: {:.2}V", battery)?;
                }
                if let Some(tx_power) = data.tx_power {
                    write!(f, "  TX Power: {} dBm", tx_power)?;
                }
                if let Some(movement) = data.movement_counter {
                    write!(f, "  Movements: {}", movement)?;
                }
                if let Some(sequence) = data.measurement_sequence {
                    write!(f, "  Sequence: {}", sequence)?;
                }
                if !data.mac_address.is_empty() {
                    write!(f, "  MAC: {}", data.mac_address)?;
                }
            }
            RuuviData::V6(data) => {
                if let Some(temp) = data.temperature {
                    write!(f, "  Temperature: {:.2}°C", temp)?;
                }
                if let Some(humidity) = data.humidity {
                    write!(f, "  Humidity: {:.2}%", humidity)?;
                }
                if let Some(pressure) = data.pressure {
                    write!(f, "  Pressure: {} Pa", pressure)?;
                }
            }
            RuuviData::E1(_) => {
                write!(f, "  Encrypted data")?;
            }
        }

        writeln!(f)?;

        Ok(())
    }
}
