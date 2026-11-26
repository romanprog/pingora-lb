// my_macros/src/lib.rs
use proc_macro::TokenStream;
use quote::quote;
use syn::{parse_macro_input, Data, DeriveInput, Fields};

// 1. Register `secret` as a helper attribute for this derive macro:
#[proc_macro_derive(Describe, attributes(secret))]
pub fn derive_describe(item: TokenStream) -> TokenStream {
    let input = parse_macro_input!(item as DeriveInput);
    let struct_name = &input.ident;

    let fields = match &input.data {
        Data::Struct(data) => match &data.fields {
            Fields::Named(fields) => &fields.named,
            _ => panic!("Only named fields supported"),
        },
        _ => panic!("Only structs supported"),
    };

    // 2. Build a `println!` statement for each field depending on `#[secret]`:
    let print_lines = fields.iter().map(|f| {
        let name = &f.ident;

        // Check if `#[secret]` attribute is attached to this field:
        let is_secret = f.attrs.iter().any(|attr| attr.path().is_ident("secret"));

        if is_secret {
            quote! {
                println!("  {}: <REDACTED>", stringify!(#name));
            }
        } else {
            quote! {
                println!("  {}: {:?}", stringify!(#name), self.#name);
            }   
        }
    });

    let expanded = quote! {
        impl #struct_name {
            pub fn print_fields(&self) {
                println!("=== {} ===", stringify!(#struct_name));
                #( #print_lines )*
            }
        }
    };

    TokenStream::from(expanded)
}