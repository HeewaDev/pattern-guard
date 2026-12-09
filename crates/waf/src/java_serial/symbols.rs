//! The terminal symbols and constants of the stream grammar.

// Terminal symbols and constants (Java Object Serialization Specification, 6.4.2).
pub(super) const MAGIC: [u8; 4] = [0xAC, 0xED, 0x00, 0x05];
pub(super) const TC_NULL: u8 = 0x70;
pub(super) const TC_REFERENCE: u8 = 0x71;
pub(super) const TC_CLASSDESC: u8 = 0x72;
pub(super) const TC_OBJECT: u8 = 0x73;
pub(super) const TC_STRING: u8 = 0x74;
pub(super) const TC_ARRAY: u8 = 0x75;
pub(super) const TC_CLASS: u8 = 0x76;
pub(super) const TC_BLOCKDATA: u8 = 0x77;
pub(super) const TC_ENDBLOCKDATA: u8 = 0x78;
pub(super) const TC_RESET: u8 = 0x79;
pub(super) const TC_BLOCKDATALONG: u8 = 0x7A;
pub(super) const TC_EXCEPTION: u8 = 0x7B;
pub(super) const TC_LONGSTRING: u8 = 0x7C;
pub(super) const TC_PROXYCLASSDESC: u8 = 0x7D;
pub(super) const TC_ENUM: u8 = 0x7E;
pub(super) const BASE_WIRE_HANDLE: u32 = 0x7E_0000;
pub(super) const SC_WRITE_METHOD: u8 = 0x01;
pub(super) const SC_SERIALIZABLE: u8 = 0x02;
pub(super) const SC_EXTERNALIZABLE: u8 = 0x04;
pub(super) const SC_BLOCK_DATA: u8 = 0x08;
