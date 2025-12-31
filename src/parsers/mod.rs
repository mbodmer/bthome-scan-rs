use btleplug::api::CentralEvent;
use serde::Serialize;

pub mod bthome;
pub mod ruuvi;

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum ParsedPacket {
    BTHome(bthome::BThomePacket),
    Ruuvi(ruuvi::RuuviPacket),
    Ignored,
}

impl ParsedPacket {
    /// Factory function to parse CentralEvent into ParsedPacket  
    pub fn from_event(event: &CentralEvent, address: &str, encryption_key: Option<&str>) -> Self {
        match event {
            CentralEvent::ServiceDataAdvertisement {
                id: _,
                service_data,
            } => {
                for (uuid, data) in service_data {
                    if *uuid == bthome::BTHOME_UUID
                        && let Ok(packet) = bthome::bthome_parser(data, encryption_key, address)
                    {
                        return ParsedPacket::BTHome(packet);
                    }
                }
            }

            CentralEvent::ManufacturerDataAdvertisement {
                id: _,
                manufacturer_data,
            } => {
                // Try Ruuvi protocol
                if let Some(data) = manufacturer_data.get(&0x0499)
                    && let Ok(ruuvi_data) = ruuvi_decoders::decode(&hex::encode(data))
                {
                    return ParsedPacket::Ruuvi(ruuvi::RuuviPacket(ruuvi_data));
                }
            }
            _ => {}
        }

        // No recognized protocol found
        ParsedPacket::Ignored
    }
}

// Implement Display for ParsedPacket to delegate to protocol-specific Display
impl std::fmt::Display for ParsedPacket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParsedPacket::BTHome(packet) => write!(f, "{}", packet),
            ParsedPacket::Ruuvi(packet) => write!(f, "{}", packet),
            ParsedPacket::Ignored => write!(f, "Ignored Packet"),
        }
    }
}
