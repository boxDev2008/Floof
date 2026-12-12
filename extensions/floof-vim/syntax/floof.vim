if exists("b:current_syntax")
  finish
endif

syn keyword floofConditional if else match is
syn keyword floofRepeat while for do
syn keyword floofStatement return break continue
syn keyword floofKeyword new free cast sizeof typeof typeinfo
syn keyword floofStructure struct enum
syn keyword floofStorage pub extern const typename attrdef
syn keyword floofInclude module using as require
syn keyword floofBoolean true false
syn keyword floofNull null
syn keyword floofIntrinsic atomic_load atomic_store atomic_exchange atomic_compare_exchange
syn keyword floofIntrinsic atomic_add atomic_sub atomic_and atomic_or atomic_xor atomic_fence
syn keyword floofType void i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 bool char usize ssize any typeid

syn match floofUserType "\<\u\w*\>"
syn match floofFunction "\<\h\w*\ze\s*\%(<[^<>()]*>\)\=\s*("
syn match floofAttribute "@\h\w*"

syn match floofNumber "\<0[xX]\x\+[uUlL]*\>"
syn match floofNumber "\<\d\+[uUlL]*\>"
syn match floofFloat "\<\d\+\.\d\+\%([eE][+-]\=\d\+\)\=[fF]\=\>"
syn match floofFloat "\<\d\+[eE][+-]\=\d\+[fF]\=\>"

syn match floofEscape "\\." contained
syn region floofString start=+"+ skip=+\\.+ end=+"+ contains=floofEscape
syn match floofCharacter "'\%(\\.\|[^'\\]\)'" contains=floofEscape

syn keyword floofTodo TODO FIXME XXX NOTE contained
syn region floofComment start="//" end="$" contains=floofTodo,@Spell
syn region floofComment start="/\*" end="\*/" contains=floofTodo,@Spell

hi def link floofConditional Conditional
hi def link floofRepeat Repeat
hi def link floofStatement Statement
hi def link floofKeyword Keyword
hi def link floofStructure Structure
hi def link floofStorage StorageClass
hi def link floofInclude Include
hi def link floofBoolean Boolean
hi def link floofNull Constant
hi def link floofIntrinsic Function
hi def link floofType Type
hi def link floofUserType Type
hi def link floofFunction Function
hi def link floofAttribute PreProc
hi def link floofNumber Number
hi def link floofFloat Float
hi def link floofEscape SpecialChar
hi def link floofString String
hi def link floofCharacter Character
hi def link floofTodo Todo
hi def link floofComment Comment

let b:current_syntax = "floof"
