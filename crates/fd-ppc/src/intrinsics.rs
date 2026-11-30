use fd_ir::{IntrinsicDesc, Ty};

macro_rules! intrinsics {
    ($($index:literal $konst:ident $name:literal ($($param:ident),*) -> ($($result:ident),*) $pure:literal;)*) => {
        $(pub const $konst: u32 = $index;)*
        pub static INTRINSICS: &[IntrinsicDesc] = &[$(IntrinsicDesc {
            name: $name,
            params: &[$(Ty::$param),*],
            results: &[$(Ty::$result),*],
            pure: $pure,
        }),*];
    };
}

intrinsics! {
    0 VPERM "vperm" (I128, I128, I128) -> (I128) true;
    1 VPKD3D "vpkd3d" (I128, I128, I32) -> (I128) true;
    2 VUPKD3D "vupkd3d" (I128, I32) -> (I128) true;
    3 VEXPTEFP "vexptefp" (I128) -> (I128) true;
    4 VLOGEFP "vlogefp" (I128) -> (I128) true;
    5 SYNC "sync" () -> () false;
    6 EIEIO "eieio" () -> () false;
    7 ISYNC "isync" () -> () false;
    8 MFTB "mftb" () -> (I64) false;
}
