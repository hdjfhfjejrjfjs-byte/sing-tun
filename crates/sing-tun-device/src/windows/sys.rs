//! Raw Win32 (`kernel32`, `iphlpapi`, `dnsapi`, `fwpuclnt`, `ole32`, `ntdll`) FFI declarations
//! and ABI-verified data structures for `#[cfg(target_os = "windows")]`.

#![allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]

use super::guid::Guid;

pub type HANDLE = isize;
pub type HMODULE = isize;
pub type BOOL = i32;
pub type DWORD = u32;
pub type ULONG = u32;
pub type USHORT = u16;
pub type NET_LUID = u64;

pub const AF_UNSPEC_WIN: u16 = 0;
pub const AF_INET_WIN: u16 = 2;
pub const AF_INET6_WIN: u16 = 23;

pub const NO_ERROR: u32 = 0;
pub const ERROR_HANDLE_EOF: u32 = 38;
pub const ERROR_BUFFER_OVERFLOW: u32 = 111;
pub const ERROR_ALREADY_EXISTS: u32 = 183;
pub const ERROR_MORE_DATA: u32 = 234;
pub const ERROR_NO_MORE_ITEMS: u32 = 259;
pub const ERROR_INVALID_DATA: u32 = 13;
pub const ERROR_NOT_FOUND: u32 = 1168;
pub const ERROR_OBJECT_ALREADY_EXISTS: u32 = 5010;

pub const INFINITE: u32 = 0xFFFF_FFFF;
pub const WAIT_OBJECT_0: u32 = 0;

pub const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0000_0008;
pub const LOAD_LIBRARY_SEARCH_APPLICATION_DIR: u32 = 0x0000_0200;
pub const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

pub const IF_OPER_STATUS_UP: i32 = 1;
pub const DAD_STATE_PREFERRED: i32 = 4;
pub const ROUTER_DISCOVERY_DISABLED: i32 = 0;

pub const DNS_INTERFACE_SETTINGS_VERSION1: u32 = 1;
pub const DNS_SETTING_IPV6: u64 = 0x0001;
pub const DNS_SETTING_NAMESERVER: u64 = 0x0002;
pub const DNS_SETTING_SEARCHLIST: u64 = 0x0004;
pub const DNS_SETTING_REGISTRATION_ENABLED: u64 = 0x0008;

// WFP constants (`fwpmu.h`)
pub const RPC_C_AUTHN_DEFAULT: u32 = 0xFFFF_FFFF;
pub const FWPM_SESSION_FLAG_DYNAMIC: u32 = 0x0000_0001;
pub const FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT: u32 = 0x0000_0008;

pub const FWP_MATCH_EQUAL: u32 = 0;

pub const FWP_EMPTY: u32 = 0;
pub const FWP_UINT8: u32 = 1;
pub const FWP_UINT16: u32 = 2;
pub const FWP_UINT32: u32 = 3;
pub const FWP_BYTE_ARRAY16_TYPE: u32 = 11;
pub const FWP_BYTE_BLOB_TYPE: u32 = 12;

pub const FWP_ACTION_FLAG_TERMINATING: u32 = 0x0000_1000;
pub const FWP_ACTION_BLOCK: u32 = 0x0000_0001 | FWP_ACTION_FLAG_TERMINATING;
pub const FWP_ACTION_PERMIT: u32 = 0x0000_0002 | FWP_ACTION_FLAG_TERMINATING;

pub const IPPROTO_ICMPV6_WIN: u8 = 58;

pub const FWPM_LAYER_ALE_AUTH_CONNECT_V4: Guid = Guid {
    data1: 0xc38d_57d1,
    data2: 0x05a7,
    data3: 0x4c33,
    data4: [0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82],
};

pub const FWPM_LAYER_ALE_AUTH_CONNECT_V6: Guid = Guid {
    data1: 0x4a72_393b,
    data2: 0x319f,
    data3: 0x44bc,
    data4: [0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4],
};

pub const FWPM_CONDITION_ALE_APP_ID: Guid = Guid {
    data1: 0xd78e_1e87,
    data2: 0x8644,
    data3: 0x4ea5,
    data4: [0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71],
};

pub const FWPM_CONDITION_IP_PROTOCOL: Guid = Guid {
    data1: 0x3971_ef2b,
    data2: 0x623e,
    data3: 0x4f9a,
    data4: [0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7],
};

pub const FWPM_CONDITION_IP_LOCAL_PORT: Guid = Guid {
    data1: 0x0c1b_a1af,
    data2: 0x5765,
    data3: 0x453f,
    data4: [0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b],
};

pub const FWPM_CONDITION_IP_REMOTE_PORT: Guid = Guid {
    data1: 0xc35a_604d,
    data2: 0xd22b,
    data3: 0x4e1a,
    data4: [0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b],
};

pub const FWPM_CONDITION_IP_REMOTE_ADDRESS: Guid = Guid {
    data1: 0xb235_ae9a,
    data2: 0x1d64,
    data3: 0x49b8,
    data4: [0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45],
};

pub const FWPM_CONDITION_LOCAL_INTERFACE_INDEX: Guid = Guid {
    data1: 0x667f_d755,
    data2: 0xd695,
    data3: 0x434a,
    data4: [0x8a, 0xf5, 0xd3, 0x83, 0x5a, 0x12, 0x59, 0xbc],
};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockaddrIn4Win {
    pub sin_family: u16,
    pub sin_port: u16,
    pub sin_addr: [u8; 4],
    pub sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockaddrIn6Win {
    pub sin6_family: u16,
    pub sin6_port: u16,
    pub sin6_flowinfo: u32,
    pub sin6_addr: [u8; 16],
    pub sin6_scope_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union SockaddrInet {
    pub ipv4: SockaddrIn4Win,
    pub ipv6: SockaddrIn6Win,
    pub si_family: u16,
}

impl Default for SockaddrInet {
    fn default() -> Self {
        // SAFETY: all-zeros is valid for `SOCKADDR_INET`.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IpAddressPrefixWin {
    pub prefix: SockaddrInet,
    pub prefix_length: u8,
    pub _pad: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MibUnicastIpAddressRow {
    pub address: SockaddrInet,
    #[cfg(any(target_arch = "x86", target_arch = "arm"))]
    pub _pad32: [u8; 4],
    pub interface_luid: NET_LUID,
    pub interface_index: u32,
    pub prefix_origin: i32,
    pub suffix_origin: i32,
    pub valid_lifetime: u32,
    pub preferred_lifetime: u32,
    pub on_link_prefix_length: u8,
    pub skip_as_source: u8,
    pub _pad_dad: [u8; 2],
    pub dad_state: i32,
    pub scope_id: u32,
    pub creation_time_stamp: i64,
}

#[repr(C)]
pub struct MibUnicastIpAddressTable {
    pub num_entries: u32,
    #[cfg(any(target_arch = "x86", target_arch = "arm"))]
    pub _pad32: [u8; 4],
    pub table: [MibUnicastIpAddressRow; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MibIpForwardRow2 {
    pub interface_luid: NET_LUID,
    pub interface_index: u32,
    pub destination_prefix: IpAddressPrefixWin,
    pub next_hop: SockaddrInet,
    pub site_prefix_length: u8,
    pub _pad0: [u8; 3],
    pub valid_lifetime: u32,
    pub preferred_lifetime: u32,
    pub metric: u32,
    pub protocol: i32,
    pub loopback: u8,
    pub autoconfigure_address: u8,
    pub publish: u8,
    pub immortal: u8,
    pub age: u32,
    pub origin: i32,
}

#[repr(C)]
pub struct MibIpForwardTable2 {
    pub num_entries: u32,
    #[cfg(any(target_arch = "x86", target_arch = "arm"))]
    pub _pad32: [u8; 4],
    pub table: [MibIpForwardRow2; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MibIpInterfaceRow {
    pub family: u16,
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub _pad64: [u8; 6],
    #[cfg(any(target_arch = "x86", target_arch = "arm"))]
    pub _pad32: [u8; 6],
    pub interface_luid: NET_LUID,
    pub interface_index: u32,
    pub max_reassembly_size: u32,
    pub interface_identifier: u64,
    pub min_router_advertisement_interval: u32,
    pub max_router_advertisement_interval: u32,
    pub advertising_enabled: u8,
    pub forwarding_enabled: u8,
    pub weak_host_send: u8,
    pub weak_host_receive: u8,
    pub use_automatic_metric: u8,
    pub use_neighbor_unreachability_detection: u8,
    pub managed_address_configuration_supported: u8,
    pub other_stateful_configuration_supported: u8,
    pub advertise_default_route: u8,
    pub _pad_rd: [u8; 3],
    pub router_discovery_behavior: i32,
    pub dad_transmits: u32,
    pub base_reachable_time: u32,
    pub retransmit_time: u32,
    pub path_mtu_discovery_timeout: u32,
    pub link_local_address_behavior: i32,
    pub link_local_address_timeout: u32,
    pub zone_indices: [u32; 16],
    pub site_prefix_length: u32,
    pub metric: u32,
    pub nl_mtu: u32,
    pub connected: u8,
    pub supports_wake_up_patterns: u8,
    pub supports_neighbor_discovery: u8,
    pub supports_router_discovery: u8,
    pub reachable_time: u32,
    pub transmit_offload: u8,
    pub receive_offload: u8,
    pub disable_default_routes: u8,
    pub _pad_end: [u8; 1],
}

#[repr(C)]
pub struct MibIpInterfaceTable {
    pub num_entries: u32,
    pub _pad: [u8; 4],
    pub table: [MibIpInterfaceRow; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SocketAddressWin {
    pub lp_sockaddr: *mut SockaddrInet,
    pub i_sockaddr_length: i32,
}

#[repr(C)]
pub struct IpAdapterUnicastAddressLh {
    pub length: u32,
    pub flags: u32,
    pub next: *mut IpAdapterUnicastAddressLh,
    pub address: SocketAddressWin,
    pub prefix_origin: i32,
    pub suffix_origin: i32,
    pub dad_state: i32,
    pub valid_lifetime: u32,
    pub preferred_lifetime: u32,
    pub lease_lifetime: u32,
    pub on_link_prefix_length: u8,
}

#[repr(C)]
pub struct IpAdapterAddressesLh {
    pub length: u32,
    pub if_index: u32,
    pub next: *mut IpAdapterAddressesLh,
    pub adapter_name: *mut u8,
    pub first_unicast_address: *mut IpAdapterUnicastAddressLh,
    pub first_anycast_address: *mut core::ffi::c_void,
    pub first_multicast_address: *mut core::ffi::c_void,
    pub first_dns_server_address: *mut core::ffi::c_void,
    pub dns_suffix: *mut u16,
    pub description: *mut u16,
    pub friendly_name: *mut u16,
    pub physical_address: [u8; 8],
    pub physical_address_length: u32,
    pub flags: u32,
    pub mtu: u32,
    pub if_type: u32,
    pub oper_status: i32,
    pub ipv6_if_index: u32,
    pub zone_indices: [u32; 16],
    pub first_prefix: *mut core::ffi::c_void,
    pub transmit_link_speed: u64,
    pub receive_link_speed: u64,
    pub first_wins_server_address: *mut core::ffi::c_void,
    pub first_gateway_address: *mut core::ffi::c_void,
    pub ipv4_metric: u32,
    pub ipv6_metric: u32,
    pub luid: NET_LUID,
}

#[repr(C)]
pub struct DnsInterfaceSettings {
    pub version: u32,
    pub _pad: u32,
    pub flags: u64,
    pub domain: *const u16,
    pub name_server: *const u16,
    pub search_list: *const u16,
    pub registration_enabled: u32,
    pub register_adapter_name: u32,
    pub enable_llmnr: u32,
    pub query_adapter_name: u32,
    pub profile_name_server: *const u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwpmDisplayData0 {
    pub name: *const u16,
    pub description: *const u16,
}

#[repr(C)]
pub struct FwpmSession0 {
    pub session_key: Guid,
    pub display_data: FwpmDisplayData0,
    pub flags: u32,
    pub txn_wait_timeout_in_msec: u32,
    pub process_id: u32,
    pub sid: *mut core::ffi::c_void,
    pub username: *const u16,
    pub kernel_mode: BOOL,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FwpByteBlob {
    pub size: u32,
    pub data: *mut u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwpByteArray16 {
    pub byte_array16: [u8; 16],
}

#[repr(C)]
pub struct FwpmSubLayer0 {
    pub sub_layer_key: Guid,
    pub display_data: FwpmDisplayData0,
    pub flags: u32,
    pub provider_key: *const Guid,
    pub provider_data: FwpByteBlob,
    pub weight: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwpValue0 {
    pub value_type: u32,
    pub value: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwpmFilterCondition0 {
    pub field_key: Guid,
    pub match_type: u32,
    pub condition_value: FwpValue0,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwpmAction0 {
    pub action_type: u32,
    pub filter_type: Guid,
}

#[repr(C)]
pub struct FwpmFilter0 {
    pub filter_key: Guid,
    pub display_data: FwpmDisplayData0,
    pub flags: u32,
    pub provider_key: *const Guid,
    pub provider_data: FwpByteBlob,
    pub layer_key: Guid,
    pub sub_layer_key: Guid,
    pub weight: FwpValue0,
    pub num_filter_conditions: u32,
    pub filter_condition: *const FwpmFilterCondition0,
    pub action: FwpmAction0,
    pub _offset1: [u8; 4],
    pub raw_context: Guid,
    pub reserved: *mut Guid,
    pub filter_id: u64,
    pub effective_weight: FwpValue0,
}

#[link(name = "kernel32")]
extern "system" {
    pub fn LoadLibraryExW(lpLibFileName: *const u16, hFile: HANDLE, dwFlags: DWORD) -> HMODULE;
    pub fn GetProcAddress(hModule: HMODULE, lpProcName: *const u8) -> *const core::ffi::c_void;
    pub fn GetLastError() -> DWORD;
    pub fn CreateEventW(
        lpEventAttributes: *const core::ffi::c_void,
        bManualReset: BOOL,
        bInitialState: BOOL,
        lpName: *const u16,
    ) -> HANDLE;
    pub fn SetEvent(hEvent: HANDLE) -> BOOL;
    pub fn CloseHandle(hObject: HANDLE) -> BOOL;
    pub fn WaitForMultipleObjects(
        nCount: DWORD,
        lpHandles: *const HANDLE,
        bWaitAll: BOOL,
        dwMilliseconds: DWORD,
    ) -> DWORD;
    pub fn GetModuleFileNameW(hModule: HMODULE, lpFilename: *mut u16, nSize: DWORD) -> DWORD;
}

#[link(name = "iphlpapi")]
extern "system" {
    pub fn FreeMibTable(Memory: *mut core::ffi::c_void);
    pub fn InitializeIpInterfaceEntry(Row: *mut MibIpInterfaceRow);
    pub fn GetIpInterfaceEntry(Row: *mut MibIpInterfaceRow) -> ULONG;
    pub fn SetIpInterfaceEntry(Row: *mut MibIpInterfaceRow) -> ULONG;
    pub fn GetIpInterfaceTable(Family: USHORT, Table: *mut *mut MibIpInterfaceTable) -> ULONG;
    pub fn InitializeUnicastIpAddressEntry(Row: *mut MibUnicastIpAddressRow);
    pub fn CreateUnicastIpAddressEntry(Row: *const MibUnicastIpAddressRow) -> ULONG;
    pub fn DeleteUnicastIpAddressEntry(Row: *const MibUnicastIpAddressRow) -> ULONG;
    pub fn GetUnicastIpAddressTable(
        Family: USHORT,
        Table: *mut *mut MibUnicastIpAddressTable,
    ) -> ULONG;
    pub fn InitializeIpForwardEntry(PMibIpForwardRow2: *mut MibIpForwardRow2);
    pub fn CreateIpForwardEntry2(Row: *const MibIpForwardRow2) -> ULONG;
    pub fn DeleteIpForwardEntry2(Row: *const MibIpForwardRow2) -> ULONG;
    pub fn GetIpForwardTable2(Family: USHORT, Table: *mut *mut MibIpForwardTable2) -> ULONG;
    pub fn ConvertInterfaceLuidToGuid(
        InterfaceLuid: *const NET_LUID,
        InterfaceGuid: *mut Guid,
    ) -> ULONG;
    pub fn ConvertInterfaceLuidToIndex(
        InterfaceLuid: *const NET_LUID,
        InterfaceIndex: *mut u32,
    ) -> ULONG;
    pub fn GetAdaptersAddresses(
        Family: ULONG,
        Flags: ULONG,
        Reserved: *mut core::ffi::c_void,
        AdapterAddresses: *mut IpAdapterAddressesLh,
        SizePointer: *mut ULONG,
    ) -> ULONG;
    pub fn NotifyIpInterfaceChange(
        Family: USHORT,
        Callback: Option<
            unsafe extern "system" fn(
                CallerContext: *mut core::ffi::c_void,
                Row: *mut MibIpInterfaceRow,
                NotificationType: i32,
            ),
        >,
        CallerContext: *mut core::ffi::c_void,
        InitialNotification: u8,
        NotificationHandle: *mut HANDLE,
    ) -> ULONG;
    pub fn CancelMibChangeNotify2(NotificationHandle: HANDLE) -> ULONG;
}

#[link(name = "dnsapi")]
extern "system" {
    pub fn DnsFlushResolverCache() -> BOOL;
}

#[link(name = "ole32")]
extern "system" {
    pub fn CoCreateGuid(pguid: *mut Guid) -> i32;
}

#[link(name = "ntdll")]
extern "system" {
    pub fn RtlGetNtVersionNumbers(
        MajorVersion: *mut ULONG,
        MinorVersion: *mut ULONG,
        BuildNumber: *mut ULONG,
    );
}

#[link(name = "fwpuclnt")]
extern "system" {
    pub fn FwpmEngineOpen0(
        serverName: *const u16,
        authnService: u32,
        authIdentity: *const core::ffi::c_void,
        session: *const FwpmSession0,
        engineHandle: *mut HANDLE,
    ) -> DWORD;
    pub fn FwpmEngineClose0(engineHandle: HANDLE) -> DWORD;
    pub fn FwpmSubLayerAdd0(
        engineHandle: HANDLE,
        subLayer: *const FwpmSubLayer0,
        sd: *const core::ffi::c_void,
    ) -> DWORD;
    pub fn FwpmFilterAdd0(
        engineHandle: HANDLE,
        filter: *const FwpmFilter0,
        sd: *const core::ffi::c_void,
        id: *mut u64,
    ) -> DWORD;
    pub fn FwpmGetAppIdFromFileName0(fileName: *const u16, appId: *mut *mut FwpByteBlob) -> DWORD;
    pub fn FwpmFreeMemory0(p: *mut *mut core::ffi::c_void);
}
