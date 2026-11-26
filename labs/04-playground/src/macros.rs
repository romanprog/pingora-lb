#[macro_export]
macro_rules! debug_val {
    // Branch 1: 1 argument
    ($val:expr) => {
        println!("[{}:{}] {} = {:?}", file!(), line!(), stringify!($val), $val);
    };

    // Branch 2: 2 arguments (custom tag + value)
    ($tag:expr, $val:expr) => {
        println!("[{}:{}] [{}] {} = {:?}", file!(), line!(), $tag, stringify!($val), $val);
    };
}

#[macro_export]
macro_rules! make_id {
    // Takes an identifier ($name:ident) and a type ($t:ty)
    ($name:ident, $t:ty) => {
        #[derive(Debug, Clone, Copy)]
        pub struct $name(pub $t);
    };
}

#[macro_export]
macro_rules! inspect {
    // 1. Narrowest: requires exact word `hex` followed by any expression
    (hex $val:expr) => {
        println!("[Branch 1: hex] 0x{:X}", $val);
    };

    // 2. Medium: accepts ONLY a single variable name (:ident)
    ($var:ident) => {
        println!("[Branch 2: ident] var '{}' = {:?}", stringify!($var), $var);
    };

    // 3. Widest (catch-all): accepts ANY expression (math, function calls, literals)
    ($calc:expr) => {
        println!("[Branch 3: expr] result = {:?}", $calc);
    };
}
#[macro_export]
macro_rules! debug_val_multiple {
    // Matches 1 or more expressions separated by commas:
    ( $( $val:expr ),+ ) => {
        // Repeats `println!` for each matched `$val`:
        $(
            println!("[{}:{}] {} = {:?}", file!(), line!(), stringify!($val), $val);
        )+
    };
}

#[macro_export]
macro_rules! header_rules {
    // Matches 1+ pairs of `key => value` separated by commas, with optional trailing comma `$(,)?`
    ( $( $k:expr => $v:expr ),+ $(,)? ) => {{
        let mut list: Vec<(String, String)> = Vec::new();
        $(
            list.push(($k.to_string(), $v.to_string()));
        )+
        list // Returned as the value of the `{{ ... }}` block
    }};
}