use proc_macro2::TokenStream;
use quote::quote;

pub fn render(is_async: bool) -> TokenStream {
    let client_import = if is_async {
        quote! {
            cfg_if::cfg_if! {
                if #[cfg(feature = "net-tokio")] {
                    use rsdns::clients::tokio::Client;
                } else if #[cfg(feature = "net-smol")] {
                    use rsdns::clients::smol::Client;
                } else {
                    compile_error!("One of the async net features must be enabled!!!");
                }
            }
        }
    } else {
        quote! {
            use rsdns::clients::std::Client;
        }
    };
    let async_kw = is_async.then(|| quote!(async));
    let await_kw = is_async.then(|| quote!(.await));

    quote! {
        use crate::{args::Args, fmt::Format};
        use anyhow::Result;
        use rsdns::records::Class;
        use std::time::SystemTime;

        #client_import

        pub #async_kw fn main() -> Result<()> {
            let mut buf = [0u8; u16::MAX as usize];

            let args = Args::get()?;
            let mut format = Format::new(&args);
            if args.has_read_path() {
                return format.read();
            }

            let mut client = Client::new(args.config.clone()) #await_kw ?;

            for qname in args.qnames.iter() {
                let now = SystemTime::now();
                let size = client
                    .query_raw(qname, args.qtype(), Class::IN, &mut buf) #await_kw ?;
                let elapsed = now.elapsed().expect("time failed");
                format.add(
                    Some(qname),
                    Some(args.qtype()),
                    &buf[..size],
                    Some(args.config.nameserver()),
                    Some(now),
                    Some(elapsed),
                )?;
            }

            format.done()?;

            Ok(())
        }
    }
}
