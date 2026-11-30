use fd_ir::{IsaDesc, RegClass, RegDesc, RegId};

macro_rules! regs {
    ($($index:literal $konst:ident $name:literal $bits:literal $class:ident;)*) => {
        $(pub const $konst: RegId = RegId($index);)*
        pub static REGS: &[RegDesc] = &[$(RegDesc::new($name, $bits, RegClass::$class)),*];
    };
}

regs! {
    0 R0 "r0" 64 Gpr; 1 R1 "r1" 32 Gpr; 2 R2 "r2" 64 Gpr; 3 R3 "r3" 64 Gpr; 4 R4 "r4" 64 Gpr;
    5 R5 "r5" 64 Gpr; 6 R6 "r6" 64 Gpr; 7 R7 "r7" 64 Gpr; 8 R8 "r8" 64 Gpr; 9 R9 "r9" 64 Gpr;
    10 R10 "r10" 64 Gpr; 11 R11 "r11" 64 Gpr; 12 R12 "r12" 64 Gpr; 13 R13 "r13" 64 Gpr;
    14 R14 "r14" 64 Gpr; 15 R15 "r15" 64 Gpr; 16 R16 "r16" 64 Gpr; 17 R17 "r17" 64 Gpr;
    18 R18 "r18" 64 Gpr; 19 R19 "r19" 64 Gpr; 20 R20 "r20" 64 Gpr; 21 R21 "r21" 64 Gpr;
    22 R22 "r22" 64 Gpr; 23 R23 "r23" 64 Gpr; 24 R24 "r24" 64 Gpr; 25 R25 "r25" 64 Gpr;
    26 R26 "r26" 64 Gpr; 27 R27 "r27" 64 Gpr; 28 R28 "r28" 64 Gpr; 29 R29 "r29" 64 Gpr;
    30 R30 "r30" 64 Gpr; 31 R31 "r31" 64 Gpr; 32 F0 "f0" 64 Float; 33 F1 "f1" 64 Float;
    34 F2 "f2" 64 Float; 35 F3 "f3" 64 Float; 36 F4 "f4" 64 Float; 37 F5 "f5" 64 Float;
    38 F6 "f6" 64 Float; 39 F7 "f7" 64 Float; 40 F8 "f8" 64 Float; 41 F9 "f9" 64 Float;
    42 F10 "f10" 64 Float; 43 F11 "f11" 64 Float; 44 F12 "f12" 64 Float; 45 F13 "f13" 64 Float;
    46 F14 "f14" 64 Float; 47 F15 "f15" 64 Float; 48 F16 "f16" 64 Float; 49 F17 "f17" 64 Float;
    50 F18 "f18" 64 Float; 51 F19 "f19" 64 Float; 52 F20 "f20" 64 Float; 53 F21 "f21" 64 Float;
    54 F22 "f22" 64 Float; 55 F23 "f23" 64 Float; 56 F24 "f24" 64 Float; 57 F25 "f25" 64 Float;
    58 F26 "f26" 64 Float; 59 F27 "f27" 64 Float; 60 F28 "f28" 64 Float; 61 F29 "f29" 64 Float;
    62 F30 "f30" 64 Float; 63 F31 "f31" 64 Float; 64 V0 "v0" 128 Vector; 65 V1 "v1" 128 Vector;
    66 V2 "v2" 128 Vector; 67 V3 "v3" 128 Vector; 68 V4 "v4" 128 Vector; 69 V5 "v5" 128 Vector;
    70 V6 "v6" 128 Vector; 71 V7 "v7" 128 Vector; 72 V8 "v8" 128 Vector; 73 V9 "v9" 128 Vector;
    74 V10 "v10" 128 Vector; 75 V11 "v11" 128 Vector; 76 V12 "v12" 128 Vector; 77 V13 "v13" 128 Vector;
    78 V14 "v14" 128 Vector; 79 V15 "v15" 128 Vector; 80 V16 "v16" 128 Vector; 81 V17 "v17" 128 Vector;
    82 V18 "v18" 128 Vector; 83 V19 "v19" 128 Vector; 84 V20 "v20" 128 Vector; 85 V21 "v21" 128 Vector;
    86 V22 "v22" 128 Vector; 87 V23 "v23" 128 Vector; 88 V24 "v24" 128 Vector; 89 V25 "v25" 128 Vector;
    90 V26 "v26" 128 Vector; 91 V27 "v27" 128 Vector; 92 V28 "v28" 128 Vector; 93 V29 "v29" 128 Vector;
    94 V30 "v30" 128 Vector; 95 V31 "v31" 128 Vector; 96 V32 "v32" 128 Vector; 97 V33 "v33" 128 Vector;
    98 V34 "v34" 128 Vector; 99 V35 "v35" 128 Vector; 100 V36 "v36" 128 Vector; 101 V37 "v37" 128 Vector;
    102 V38 "v38" 128 Vector; 103 V39 "v39" 128 Vector; 104 V40 "v40" 128 Vector; 105 V41 "v41" 128 Vector;
    106 V42 "v42" 128 Vector; 107 V43 "v43" 128 Vector; 108 V44 "v44" 128 Vector; 109 V45 "v45" 128 Vector;
    110 V46 "v46" 128 Vector; 111 V47 "v47" 128 Vector; 112 V48 "v48" 128 Vector; 113 V49 "v49" 128 Vector;
    114 V50 "v50" 128 Vector; 115 V51 "v51" 128 Vector; 116 V52 "v52" 128 Vector; 117 V53 "v53" 128 Vector;
    118 V54 "v54" 128 Vector; 119 V55 "v55" 128 Vector; 120 V56 "v56" 128 Vector; 121 V57 "v57" 128 Vector;
    122 V58 "v58" 128 Vector; 123 V59 "v59" 128 Vector; 124 V60 "v60" 128 Vector; 125 V61 "v61" 128 Vector;
    126 V62 "v62" 128 Vector; 127 V63 "v63" 128 Vector; 128 V64 "v64" 128 Vector; 129 V65 "v65" 128 Vector;
    130 V66 "v66" 128 Vector; 131 V67 "v67" 128 Vector; 132 V68 "v68" 128 Vector; 133 V69 "v69" 128 Vector;
    134 V70 "v70" 128 Vector; 135 V71 "v71" 128 Vector; 136 V72 "v72" 128 Vector; 137 V73 "v73" 128 Vector;
    138 V74 "v74" 128 Vector; 139 V75 "v75" 128 Vector; 140 V76 "v76" 128 Vector; 141 V77 "v77" 128 Vector;
    142 V78 "v78" 128 Vector; 143 V79 "v79" 128 Vector; 144 V80 "v80" 128 Vector; 145 V81 "v81" 128 Vector;
    146 V82 "v82" 128 Vector; 147 V83 "v83" 128 Vector; 148 V84 "v84" 128 Vector; 149 V85 "v85" 128 Vector;
    150 V86 "v86" 128 Vector; 151 V87 "v87" 128 Vector; 152 V88 "v88" 128 Vector; 153 V89 "v89" 128 Vector;
    154 V90 "v90" 128 Vector; 155 V91 "v91" 128 Vector; 156 V92 "v92" 128 Vector; 157 V93 "v93" 128 Vector;
    158 V94 "v94" 128 Vector; 159 V95 "v95" 128 Vector; 160 V96 "v96" 128 Vector; 161 V97 "v97" 128 Vector;
    162 V98 "v98" 128 Vector; 163 V99 "v99" 128 Vector; 164 V100 "v100" 128 Vector;
    165 V101 "v101" 128 Vector; 166 V102 "v102" 128 Vector; 167 V103 "v103" 128 Vector;
    168 V104 "v104" 128 Vector; 169 V105 "v105" 128 Vector; 170 V106 "v106" 128 Vector;
    171 V107 "v107" 128 Vector; 172 V108 "v108" 128 Vector; 173 V109 "v109" 128 Vector;
    174 V110 "v110" 128 Vector; 175 V111 "v111" 128 Vector; 176 V112 "v112" 128 Vector;
    177 V113 "v113" 128 Vector; 178 V114 "v114" 128 Vector; 179 V115 "v115" 128 Vector;
    180 V116 "v116" 128 Vector; 181 V117 "v117" 128 Vector; 182 V118 "v118" 128 Vector;
    183 V119 "v119" 128 Vector; 184 V120 "v120" 128 Vector; 185 V121 "v121" 128 Vector;
    186 V122 "v122" 128 Vector; 187 V123 "v123" 128 Vector; 188 V124 "v124" 128 Vector;
    189 V125 "v125" 128 Vector; 190 V126 "v126" 128 Vector; 191 V127 "v127" 128 Vector;
    192 CR0LT "cr0lt" 1 Flag; 193 CR0GT "cr0gt" 1 Flag; 194 CR0EQ "cr0eq" 1 Flag; 195 CR0SO "cr0so" 1 Flag;
    196 CR1LT "cr1lt" 1 Flag; 197 CR1GT "cr1gt" 1 Flag; 198 CR1EQ "cr1eq" 1 Flag; 199 CR1SO "cr1so" 1 Flag;
    200 CR2LT "cr2lt" 1 Flag; 201 CR2GT "cr2gt" 1 Flag; 202 CR2EQ "cr2eq" 1 Flag; 203 CR2SO "cr2so" 1 Flag;
    204 CR3LT "cr3lt" 1 Flag; 205 CR3GT "cr3gt" 1 Flag; 206 CR3EQ "cr3eq" 1 Flag; 207 CR3SO "cr3so" 1 Flag;
    208 CR4LT "cr4lt" 1 Flag; 209 CR4GT "cr4gt" 1 Flag; 210 CR4EQ "cr4eq" 1 Flag; 211 CR4SO "cr4so" 1 Flag;
    212 CR5LT "cr5lt" 1 Flag; 213 CR5GT "cr5gt" 1 Flag; 214 CR5EQ "cr5eq" 1 Flag; 215 CR5SO "cr5so" 1 Flag;
    216 CR6LT "cr6lt" 1 Flag; 217 CR6GT "cr6gt" 1 Flag; 218 CR6EQ "cr6eq" 1 Flag; 219 CR6SO "cr6so" 1 Flag;
    220 CR7LT "cr7lt" 1 Flag; 221 CR7GT "cr7gt" 1 Flag; 222 CR7EQ "cr7eq" 1 Flag; 223 CR7SO "cr7so" 1 Flag;
    224 CA "ca" 1 Flag; 225 OV "ov" 1 Flag; 226 SO "so" 1 Flag; 227 LR "lr" 64 Other;
    228 CTR "ctr" 64 Other; 229 FPSCR "fpscr" 32 Control; 230 VSCR "vscr" 32 Control; 231 MSR "msr" 64 Control;
}

pub const NUM_REGS: usize = 231;

pub static ISA: IsaDesc = IsaDesc {
    name: "ppc64-xenon",
    ptr_bits: 32,
    regs: REGS,
    intrinsics: crate::intrinsics::INTRINSICS,
    big_endian: true,
};

#[inline]
pub const fn gpr(n: u32) -> RegId {
    RegId((n & 31) as u16)
}

#[inline]
pub const fn fpr(n: u32) -> RegId {
    RegId(F0.0 + (n & 31) as u16)
}

#[inline]
pub const fn vr(n: u32) -> RegId {
    RegId(V0.0 + (n & 127) as u16)
}

#[inline]
pub const fn crbit(n: u32) -> RegId {
    RegId(CR0LT.0 + (n & 31) as u16)
}
