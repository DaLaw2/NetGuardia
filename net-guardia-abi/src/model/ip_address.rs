use core::convert::TryFrom;

#[cfg(feature = "user")]
use aya::Pod;

pub type IPv4 = u32;
pub type IPv6 = u128;
pub type Port = u16;

#[repr(u8)]
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum IpVersion {
    V4 = 4,
    V6 = 6,
}

impl IpVersion {
    #[inline(always)]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline(always)]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            4 => Some(Self::V4),
            6 => Some(Self::V6),
            _ => None,
        }
    }

    #[inline(always)]
    pub const fn is_v4(self) -> bool {
        matches!(self, Self::V4)
    }

    #[inline(always)]
    pub const fn is_v6(self) -> bool {
        matches!(self, Self::V6)
    }
}

impl From<IpVersion> for u8 {
    #[inline(always)]
    fn from(value: IpVersion) -> Self {
        value.as_u8()
    }
}

impl TryFrom<u8> for IpVersion {
    type Error = ();

    #[inline(always)]
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::from_u8(value).ok_or(())
    }
}

#[cfg(feature = "user")]
impl serde::Serialize for IpVersion {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_u8(self.as_u8())
    }
}

#[repr(transparent)]
#[derive(Debug, Copy, Clone)]
pub struct AddrPortV4([u8; 8]);

impl AddrPortV4 {
    #[inline(always)]
    pub fn new(ip: u32, port: u16) -> Self {
        let mut key = [0u8; 8];
        key[0..4].copy_from_slice(&ip.to_ne_bytes());
        key[4..6].copy_from_slice(&port.to_ne_bytes());
        Self(key)
    }

    #[inline(always)]
    pub fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    #[inline(always)]
    pub fn ip(&self) -> IPv4 {
        let mut ip_bytes = [0u8; 4];
        ip_bytes.copy_from_slice(&self.0[0..4]);
        u32::from_ne_bytes(ip_bytes)
    }

    #[inline(always)]
    pub fn port(&self) -> Port {
        let mut port_bytes = [0u8; 2];
        port_bytes.copy_from_slice(&self.0[4..6]);
        u16::from_ne_bytes(port_bytes)
    }
}

#[cfg(feature = "user")]
unsafe impl Pod for AddrPortV4 {}

#[repr(transparent)]
#[derive(Debug, Copy, Clone)]
pub struct AddrPortV6([u8; 32]);

impl AddrPortV6 {
    #[inline(always)]
    pub fn new(ip: u128, port: u16) -> Self {
        let ip = ip.to_ne_bytes();
        let port = port.to_ne_bytes();
        let words = [
            u64::from_ne_bytes([ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7]]),
            u64::from_ne_bytes([ip[8], ip[9], ip[10], ip[11], ip[12], ip[13], ip[14], ip[15]]),
            u64::from_ne_bytes([port[0], port[1], 0, 0, 0, 0, 0, 0]),
            0,
        ];
        // SAFETY: [u64; 4] and [u8; 32] have the same size and every bit pattern is a valid [u8; 32].
        Self(unsafe { core::mem::transmute::<[u64; 4], [u8; 32]>(words) })
    }

    #[inline(always)]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[inline(always)]
    pub fn ip(&self) -> IPv6 {
        let mut ip_bytes = [0u8; 16];
        ip_bytes.copy_from_slice(&self.0[0..16]);
        u128::from_ne_bytes(ip_bytes)
    }

    #[inline(always)]
    pub fn port(&self) -> Port {
        let mut port_bytes = [0u8; 2];
        port_bytes.copy_from_slice(&self.0[16..18]);
        u16::from_ne_bytes(port_bytes)
    }
}

#[cfg(feature = "user")]
unsafe impl Pod for AddrPortV6 {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_key_holds_address_then_port_then_zero_padding() {
        let ip = u128::from_ne_bytes(core::array::from_fn(|i| i as u8 + 1));
        let key = AddrPortV6::new(ip, 0xabcd);

        assert_eq!(key.as_bytes()[..16], ip.to_ne_bytes());
        assert_eq!(key.as_bytes()[16..18], 0xabcdu16.to_ne_bytes());
        assert_eq!(key.as_bytes()[18..], [0u8; 14]);
    }
}
