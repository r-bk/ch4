use anyhow::{Result, bail};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR, WIN32_ERROR},
    NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_TUNNEL_BINDINGORDER, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    },
    Networking::WinSock::{
        ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    },
};

pub fn get_dns_servers() -> Result<Vec<IpAddr>> {
    let flags = GAA_FLAG_INCLUDE_TUNNEL_BINDINGORDER;

    let mut buf_size = 0;
    let error =
        unsafe { GetAdaptersAddresses(AF_UNSPEC.0.into(), flags, None, None, &mut buf_size) };

    match WIN32_ERROR(error) {
        ERROR_BUFFER_OVERFLOW => {}
        e => {
            bail!("GetAdaptersAddresses#1 failed: {e:?}");
        }
    }

    let block_size = std::mem::size_of::<IP_ADAPTER_ADDRESSES_LH>();
    let mut buf =
        Vec::<IP_ADAPTER_ADDRESSES_LH>::with_capacity((buf_size as usize).div_ceil(block_size) + 1);

    let mut buf_size = (buf.capacity() * block_size) as u32;
    let error = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC.0.into(),
            flags,
            None,
            Some(buf.as_mut_ptr()),
            &mut buf_size,
        )
    };

    match WIN32_ERROR(error) {
        NO_ERROR => {}
        e => {
            bail!("GetAdaptersAddresses#2 failed: {e:?}");
        }
    }

    let mut ans = Vec::new();
    let mut p_adapter = buf.as_mut_ptr();
    while !p_adapter.is_null() {
        let adapter = unsafe { &*p_adapter };
        let adapter_dns_servers = unsafe { get_adapter_dns_servers(adapter) };
        for sa in &adapter_dns_servers {
            if !ans.contains(sa) {
                ans.push(*sa);
            }
        }
        p_adapter = adapter.Next;
    }

    Ok(ans)
}

unsafe fn get_adapter_dns_servers(a: &IP_ADAPTER_ADDRESSES_LH) -> Vec<IpAddr> {
    let mut p_address = a.FirstDnsServerAddress;
    let mut ans = Vec::new();
    while !p_address.is_null() {
        let address = unsafe { &*p_address };
        let sock_addr = address.Address.lpSockaddr;
        let sock_addr_len = usize::try_from(address.Address.iSockaddrLength).unwrap_or(0);
        if !sock_addr.is_null() && sock_addr_len >= size_of::<ADDRESS_FAMILY>() {
            match unsafe { (&raw const (*sock_addr).sa_family).read_unaligned() } {
                AF_INET if sock_addr_len >= size_of::<SOCKADDR_IN>() => {
                    let s_addr = unsafe {
                        sock_addr
                            .cast::<SOCKADDR_IN>()
                            .read_unaligned()
                            .sin_addr
                            .S_un
                            .S_addr
                    };
                    let ipv4 = Ipv4Addr::from(u32::from_be(s_addr));
                    if !ipv4.is_unspecified() {
                        ans.push(ipv4.into());
                    }
                }
                AF_INET6 if sock_addr_len >= size_of::<SOCKADDR_IN6>() => {
                    let bytes = unsafe {
                        sock_addr
                            .cast::<SOCKADDR_IN6>()
                            .read_unaligned()
                            .sin6_addr
                            .u
                            .Byte
                    };
                    let ipv6 = Ipv6Addr::from(bytes);
                    if !ipv6.is_unspecified() && !is_unicast_site_local(&ipv6) {
                        ans.push(ipv6.into());
                    }
                }
                _ => {}
            }
        }
        p_address = address.Next;
    }
    ans
}

#[inline]
fn is_unicast_site_local(ipv6: &Ipv6Addr) -> bool {
    // Ipv6Addr::is_unicast_site_local is available only in nightly build for now
    (ipv6.segments()[0] & 0xffc0) == 0xfec0
}
