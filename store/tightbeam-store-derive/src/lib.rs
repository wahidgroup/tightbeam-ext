//! The `#[derive(Storable)]` and `#[derive(Catalog)]` macros of [`tightbeam-store`]: [docs/store.md][derive].
//!
//! [`tightbeam-store`]: https://docs.rs/tightbeam-store
//! [derive]: https://github.com/wahidgroup/tightbeam-ext/blob/master/docs/store.md#declare-a-type

use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote, quote_spanned, ToTokens};
use syn::ext::IdentExt;
use syn::meta::ParseNestedMeta;
use syn::parse::{Parse, ParseStream};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::token::{Comma, Paren};
use syn::{
	parenthesized, parse_macro_input, Attribute, Data, DeriveInput, Error, Fields, Ident, LitStr, Path, Result, Type,
	Visibility,
};

/// The refusal of a generic `Storable` type.
const STORABLE_GENERIC: &str = "Storable types take no generic parameters, since each one fills one table";

/// The refusal of a `Storable` type that is no struct with named fields.
const STORABLE_SHAPE: &str = "Storable supports structs with named fields";

/// The refusal of a struct with no `frame_type`.
const NO_FRAME_TYPE: &str = "Storable needs #[storable(frame_type = \"...\")] on the struct";

/// The refusal of a second `frame_type`.
const SECOND_FRAME_TYPE: &str = "Storable takes one frame_type";

/// The refusal of a `storable` key on a struct other than `frame_type` and
/// `admitted`.
const UNKNOWN_STRUCT_KEY: &str = "unsupported storable key, expected frame_type or admitted";

/// The refusal of a second `admitted`.
const SECOND_ADMITTED: &str = "Storable takes one admitted";

/// The refusal of an `id` on the struct.
const ID_ON_STRUCT: &str = "#[storable(id)] marks a field, not the struct";

/// The refusal of a struct with no `id` field.
const NO_ID_FIELD: &str = "Storable needs one field marked #[storable(id)]";

/// The refusal of a second `id` field.
const SECOND_ID_FIELD: &str = "Storable takes one #[storable(id)] field";

/// The refusal of a second `id` on one field.
const SECOND_ID_ON_FIELD: &str = "a field takes one #[storable(id)]";

/// The refusal of a `frame_type` on a field.
const FRAME_TYPE_ON_FIELD: &str = "frame_type names the table on the struct, not on a field";

/// The refusal of an `admitted` on a field.
const ADMITTED_ON_FIELD: &str = "admitted marks the struct, not a field";

/// The refusal of a `storable` key on a field other than `id`.
const UNKNOWN_FIELD_KEY: &str = "unsupported storable key on a field, expected id";

/// The refusal of a generic catalog.
const CATALOG_GENERIC: &str = "a Catalog takes no generic parameters";

/// The refusal of a catalog that is no unit struct.
const CATALOG_SHAPE: &str = "Catalog supports unit structs";

/// The refusal of a catalog with no list.
const NO_LIST: &str = "Catalog needs #[catalog(TypeA, TypeB, ...)]";

/// The refusal of a second list.
const SECOND_LIST: &str = "a Catalog takes one #[catalog(...)] list";

/// The refusal of an empty list.
const EMPTY_LIST: &str = "a Catalog lists one Storable type or more";

/// The refusal of one type listed twice.
const TYPE_TWICE: &str = "a Catalog lists each type once";

/// The refusal of a mark on a listed type other than `admitted`.
const UNKNOWN_MARK: &str = "unsupported catalog mark, expected admitted";

/// The mark of a type whose writes each store of it admits.
const ADMITTED: &str = "admitted";

/// The keywords in snake case that no raw identifier spells.
const NOT_RAW: [&str; 3] = ["crate", "self", "super"];

/// Implements `Storable` on a struct with named fields.
///
/// `#[storable(frame_type = "...")]` on the struct names its table, and
/// `#[storable(id)]` marks the one `RowId` field. `#[storable(admitted)]` on
/// the struct makes each store of it take an admission of its writes.
#[proc_macro_derive(Storable, attributes(storable))]
pub fn derive_storable(input: TokenStream) -> TokenStream {
	let input = parse_macro_input!(input as DeriveInput);
	let derived = StorableImpl::try_from(&input);
	match derived {
		Ok(derived) => derived.expand().into(),
		Err(error) => error.to_compile_error().into(),
	}
}

/// Implements `Catalog` on a unit struct, and `Holds` for each listed type.
///
/// `#[catalog(TypeA, TypeB(admitted))]` on the struct lists the `Storable`
/// types of one store, and marks each type that is `#[storable(admitted)]`.
/// A mark that the type does not carry, or a missing one, fails the build.
///
/// For a catalog `Ledger` with an admitted type, it writes
/// `LedgerAdmissions`, with one field per admitted type, named after the
/// type in snake case. An acronym reads as one word, so `HTTPServer` gives
/// `http_server`.
#[proc_macro_derive(Catalog, attributes(catalog))]
pub fn derive_catalog(input: TokenStream) -> TokenStream {
	let input = parse_macro_input!(input as DeriveInput);
	let derived = CatalogImpl::try_from(&input);
	match derived {
		Ok(derived) => derived.expand().into(),
		Err(error) => error.to_compile_error().into(),
	}
}

/// The parts of one `Storable` impl.
struct StorableImpl {
	ident: Ident,
	/// The type name that `Owner` records, without a raw `r#` prefix.
	name: LitStr,
	frame_type: LitStr,
	admitted: bool,
	id: Ident,
	id_type: Type,
}

impl TryFrom<&DeriveInput> for StorableImpl {
	type Error = Error;

	/// Read the struct `input`, its `frame_type`, and its one `id` field.
	///
	/// # Errors
	///
	/// - The [`Error`] of generic parameters, of an enum or a union, or of fields without names.
	/// - The [`Error`] of a missing, second, or malformed `frame_type`.
	/// - The [`Error`] of no `id` field, a second one, or an `id` on the struct.
	/// - The [`Error`] of an unknown `storable` key.
	fn try_from(input: &DeriveInput) -> Result<Self> {
		if !input.generics.params.is_empty() {
			return Err(Error::new(input.generics.span(), STORABLE_GENERIC));
		}

		let Data::Struct(data) = &input.data else {
			return Err(Error::new(input.span(), STORABLE_SHAPE));
		};
		let Fields::Named(fields) = &data.fields else {
			return Err(Error::new(input.span(), STORABLE_SHAPE));
		};

		let options = TypeOptions::try_from(input.attrs.as_slice())?;
		let admitted = options.admitted;
		let frame_type = options.into_frame_type(input)?;

		let mut id = None;
		for field in &fields.named {
			if !FieldOptions::try_from(field.attrs.as_slice())?.id {
				continue;
			}
			if id.is_some() {
				return Err(Error::new(field.span(), SECOND_ID_FIELD));
			}

			id = Some((field.ident.clone(), field.ty.clone()));
		}

		let Some((Some(id), id_type)) = id else {
			return Err(Error::new(input.span(), NO_ID_FIELD));
		};

		let name = LitStr::new(&input.ident.unraw().to_string(), input.ident.span());
		Ok(Self { ident: input.ident.clone(), name, frame_type, admitted, id, id_type })
	}
}

impl StorableImpl {
	fn expand(&self) -> TokenStream2 {
		let Self { ident, name, frame_type, admitted, id, id_type } = self;
		let frame_type_const = quote_spanned! { frame_type.span() =>
			::tightbeam_store::FrameType::from_static(#frame_type)
		};
		let admitted_const = admitted.then(|| quote! { const ADMITTED: bool = true; });
		let id_read = quote_spanned! { id_type.span() =>
			let id: &::tightbeam_store::RowId = &self.#id;
		};

		quote! {
			impl ::tightbeam_store::Storable for #ident {
				const FRAME_TYPE: ::tightbeam_store::FrameType = #frame_type_const;
				const OWNER: ::tightbeam_store::Owner = ::tightbeam_store::Owner::from_static(
					::core::concat!(::core::env!("CARGO_PKG_NAME"), "::", #name)
				);
				#admitted_const

				fn row_id(&self) -> ::tightbeam_store::RowId {
					#id_read
					::core::clone::Clone::clone(id)
				}
			}

			const _: ::tightbeam_store::FrameType = <#ident as ::tightbeam_store::Storable>::FRAME_TYPE;
			const _: ::tightbeam_store::Owner = <#ident as ::tightbeam_store::Storable>::OWNER;
		}
	}
}

/// The `storable` options of a struct.
#[derive(Default)]
struct TypeOptions {
	frame_type: Option<LitStr>,
	admitted: bool,
}

impl TryFrom<&[Attribute]> for TypeOptions {
	type Error = Error;

	/// Read each `storable` attribute of a struct.
	///
	/// # Errors
	///
	/// - The [`Error`] of a second `frame_type` or `admitted`, an `id` on the struct, or an unknown key.
	fn try_from(attrs: &[Attribute]) -> Result<Self> {
		let mut options = Self::default();
		for attr in attrs.iter().filter(|attr| attr.path().is_ident("storable")) {
			attr.parse_nested_meta(|meta| options.admit(&meta))?;
		}

		Ok(options)
	}
}

impl TypeOptions {
	/// Admit one key of a `storable` attribute of a struct.
	fn admit(&mut self, meta: &ParseNestedMeta) -> Result<()> {
		if meta.path.is_ident("id") {
			return Err(meta.error(ID_ON_STRUCT));
		}
		if meta.path.is_ident(ADMITTED) {
			if self.admitted {
				return Err(meta.error(SECOND_ADMITTED));
			}

			self.admitted = true;
			return Ok(());
		}
		if !meta.path.is_ident("frame_type") {
			return Err(meta.error(UNKNOWN_STRUCT_KEY));
		}
		if self.frame_type.is_some() {
			return Err(meta.error(SECOND_FRAME_TYPE));
		}

		let frame_type: LitStr = meta.value()?.parse()?;
		self.frame_type = Some(frame_type);
		Ok(())
	}

	/// The `frame_type` of the struct `input`.
	///
	/// # Errors
	///
	/// - The [`Error`] of a struct with no `frame_type`.
	fn into_frame_type(self, input: &DeriveInput) -> Result<LitStr> {
		self.frame_type.ok_or_else(|| Error::new(input.span(), NO_FRAME_TYPE))
	}
}

/// The `storable` options of a field.
#[derive(Default)]
struct FieldOptions {
	id: bool,
}

impl TryFrom<&[Attribute]> for FieldOptions {
	type Error = Error;

	/// Read each `storable` attribute of a field.
	///
	/// # Errors
	///
	/// - The [`Error`] of a second `id`, a `frame_type` or an `admitted` on a field, or an unknown key.
	fn try_from(attrs: &[Attribute]) -> Result<Self> {
		let mut options = Self::default();
		for attr in attrs.iter().filter(|attr| attr.path().is_ident("storable")) {
			attr.parse_nested_meta(|meta| options.admit(&meta))?;
		}

		Ok(options)
	}
}

impl FieldOptions {
	/// Admit one key of a `storable` attribute of a field.
	fn admit(&mut self, meta: &ParseNestedMeta) -> Result<()> {
		if meta.path.is_ident("frame_type") {
			return Err(meta.error(FRAME_TYPE_ON_FIELD));
		}
		if meta.path.is_ident(ADMITTED) {
			return Err(meta.error(ADMITTED_ON_FIELD));
		}
		if !meta.path.is_ident("id") {
			return Err(meta.error(UNKNOWN_FIELD_KEY));
		}
		if self.id {
			return Err(meta.error(SECOND_ID_ON_FIELD));
		}

		self.id = true;
		Ok(())
	}
}

/// The parts of one `Catalog` impl.
struct CatalogImpl {
	ident: Ident,
	vis: Visibility,
	listed: Vec<Listed>,
}

impl TryFrom<&DeriveInput> for CatalogImpl {
	type Error = Error;

	/// Read the unit struct `input` and the types its `catalog` attribute lists.
	///
	/// # Errors
	///
	/// - The [`Error`] of generic parameters, or of a struct with fields, an enum, or a union.
	/// - The [`Error`] of no `catalog` attribute, a second one, an empty list, or one type listed twice.
	/// - The [`Error`] of an unknown mark, or of admitted types without one field name each.
	fn try_from(input: &DeriveInput) -> Result<Self> {
		if !input.generics.params.is_empty() {
			return Err(Error::new(input.generics.span(), CATALOG_GENERIC));
		}

		let is_unit = matches!(&input.data, Data::Struct(data) if matches!(data.fields, Fields::Unit));
		if !is_unit {
			return Err(Error::new(input.span(), CATALOG_SHAPE));
		}

		let mut lists = input.attrs.iter().filter(|attr| attr.path().is_ident("catalog"));
		let Some(list) = lists.next() else {
			return Err(Error::new(input.span(), NO_LIST));
		};
		if let Some(second) = lists.next() {
			return Err(Error::new(second.span(), SECOND_LIST));
		}

		let listed = list.parse_args_with(Punctuated::<Listed, Comma>::parse_terminated)?;
		if listed.is_empty() {
			return Err(Error::new(list.span(), EMPTY_LIST));
		}

		let mut types: Vec<String> = Vec::new();
		let mut fields: Vec<String> = Vec::new();
		for entry in &listed {
			let spelled = entry.path.to_token_stream().to_string();
			if types.contains(&spelled) {
				return Err(Error::new(entry.path.span(), TYPE_TWICE));
			}

			types.push(spelled);

			let Some(field) = &entry.field else {
				continue;
			};
			let named = field.unraw().to_string();
			if fields.contains(&named) {
				return Err(Error::new(entry.path.span(), Listed::field_twice(&named, &entry.path)));
			}

			fields.push(named);
		}

		let listed = listed.into_iter().collect();
		Ok(Self { ident: input.ident.clone(), vis: input.vis.clone(), listed })
	}
}

impl CatalogImpl {
	fn expand(&self) -> TokenStream2 {
		let Self { ident, vis, listed } = self;
		let types = listed.iter().map(|entry| &entry.path);
		let holds = listed.iter().map(|entry| entry.holds(ident));
		let agreements = listed.iter().map(Listed::agreement);
		let admitted: Vec<(&Path, &Ident)> = listed
			.iter()
			.filter_map(|entry| entry.field.as_ref().map(|field| (&entry.path, field)))
			.collect();

		let (admissions_type, admissions_struct) = if admitted.is_empty() {
			(quote! { ::tightbeam_store::NoAdmissions }, quote! {})
		} else {
			let admissions = format_ident!("{}Admissions", ident.unraw(), span = ident.span());
			let doc = format!(" The admission of each type that `{}` lists as `admitted`.", ident.unraw());
			let field_docs = admitted
				.iter()
				.map(|(path, _)| format!(" The admission of `{}`.", Listed::spell(path)));

			let fields = admitted.iter().map(|(_, field)| field);
			let paths = admitted.iter().map(|(path, _)| path);
			let admits = listed.iter().map(|entry| entry.admits(&admissions));
			let declared = quote! {
				#[doc = #doc]
				#vis struct #admissions {
					#(
						#[doc = #field_docs]
						pub #fields: ::std::boxed::Box<dyn ::tightbeam_store::Admission<#paths>>,
					)*
				}

				#(#admits)*
			};

			(quote! { #admissions }, declared)
		};

		quote! {
			impl ::tightbeam_store::Catalog for #ident {
				const TABLES: ::tightbeam_store::Tables = ::tightbeam_store::Tables::new(&[
					#(::tightbeam_store::Claim::of::<#types>()),*
				]);

				type Admissions = #admissions_type;
			}

			#admissions_struct

			#(#holds)*

			#(#agreements)*

			const _: ::tightbeam_store::Tables = <#ident as ::tightbeam_store::Catalog>::TABLES;
		}
	}
}

/// One type of a catalog list, with the admissions field of an admitted one.
struct Listed {
	path: Path,
	/// The admissions field of the type, when the catalog admits its writes.
	field: Option<Ident>,
}

impl Parse for Listed {
	/// Read a type path, then an optional `(admitted)` mark.
	///
	/// # Errors
	///
	/// - The [`Error`] of a path with generic arguments, or of a mark other than `admitted`.
	/// - The [`Error`] of an admitted type whose name gives a field that no identifier spells.
	fn parse(input: ParseStream) -> Result<Self> {
		let path = input.call(Path::parse_mod_style)?;
		if !input.peek(Paren) {
			return Ok(Self { path, field: None });
		}

		let marks;
		parenthesized!(marks in input);
		let mark: Ident = marks.parse()?;
		if mark != ADMITTED || !marks.is_empty() {
			return Err(Error::new(mark.span(), UNKNOWN_MARK));
		}

		let field = Self::field(&path)?;
		Ok(Self { path, field: Some(field) })
	}
}

impl Listed {
	/// The admissions field of the type at `path`: the last segment of the
	/// path in snake case, always raw, so a keyword of any edition spells
	/// one.
	///
	/// # Errors
	///
	/// - The [`Error`] of a name whose field is a keyword that no raw identifier spells.
	fn field(path: &Path) -> Result<Ident> {
		let last = &path.segments[path.segments.len() - 1].ident;
		let name = Self::snake_case(&last.unraw().to_string());
		if NOT_RAW.contains(&name.as_str()) {
			return Err(Error::new(last.span(), Self::field_keyword(&name, path)));
		}

		Ok(Ident::new_raw(&name, last.span()))
	}

	/// The refusal of the admitted type at `path`, whose name gives the
	/// field `field` that no identifier spells.
	fn field_keyword(field: &str, path: &Path) -> String {
		let spelled = Self::spell(path);
		format!(
			"the admitted type `{spelled}` gives the admissions field `{field}`, a keyword that no identifier spells, so list it under another name, as with `use {spelled} as ...;`"
		)
	}

	/// The refusal of the admitted type at `path`, whose name gives the
	/// field `field` of an admitted type before it.
	fn field_twice(field: &str, path: &Path) -> String {
		let spelled = Self::spell(path);
		format!(
			"two admitted types of a Catalog give the admissions field `{field}`, so list `{spelled}` under another name, as with `use {spelled} as ...;`"
		)
	}

	/// `name` in snake case: an underscore before each capital that ends a
	/// lowercase run or a digit, or starts a word after an acronym.
	fn snake_case(name: &str) -> String {
		let chars: Vec<char> = name.chars().collect();
		let mut snake = String::new();
		for (index, &current) in chars.iter().enumerate() {
			let starts_word = index > 0 && current.is_uppercase() && {
				let previous = chars[index - 1];
				let next_is_lower = chars.get(index + 1).is_some_and(|next| next.is_lowercase());
				previous.is_lowercase() || previous.is_ascii_digit() || (previous.is_uppercase() && next_is_lower)
			};
			if starts_word {
				snake.push('_');
			}

			snake.extend(current.to_lowercase());
		}

		snake
	}

	/// `path` as its source spells it, without the spaces of a token stream.
	fn spell(path: &Path) -> String {
		path.to_token_stream().to_string().replace(' ', "")
	}

	/// The `Holds` impl of this type on the catalog `catalog`.
	fn holds(&self, catalog: &Ident) -> TokenStream2 {
		let path = &self.path;
		quote! { impl ::tightbeam_store::Holds<#path> for #catalog {} }
	}

	/// The check, at the build, that this entry marks the type `admitted`
	/// exactly when the type is `#[storable(admitted)]`.
	fn agreement(&self) -> TokenStream2 {
		let path = &self.path;
		let spelled = Self::spell(path);
		let admitted = quote! { <#path as ::tightbeam_store::Storable>::ADMITTED };
		let (holds, refusal) = match &self.field {
			Some(_) => (
				admitted,
				format!("the catalog lists `{spelled}` as admitted, so mark it #[storable(admitted)]"),
			),
			None => (
				quote! { !#admitted },
				format!("`{spelled}` is #[storable(admitted)], so the catalog lists it as `{spelled}(admitted)`"),
			),
		};

		quote_spanned! { path.span() =>
			const _: () = ::core::assert!(#holds, #refusal);
		}
	}

	/// The `Admission` impl of this type on the admissions `admissions`: the
	/// field of an admitted type, and `NoAdmissions` for another.
	fn admits(&self, admissions: &Ident) -> TokenStream2 {
		let path = &self.path;
		let admission = match &self.field {
			Some(field) => quote! { &*self.#field },
			None => quote! { &::tightbeam_store::NoAdmissions },
		};

		quote! {
			impl ::tightbeam_store::Admission<#path> for #admissions {
				fn admit(
					&self,
					record: &::tightbeam_store::Record<#path>,
				) -> ::core::result::Result<(), ::tightbeam_store::Refusal> {
					::tightbeam_store::Admission::<#path>::admit(#admission, record)
				}
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use syn::parse_quote;

	use super::*;

	tightbeam::tb_cases! {
		fn a_struct_with_a_frame_type_and_an_id_is_read(input: DeriveInput) -> Result<()> {
			let derived = StorableImpl::try_from(&input)?;
			let frame_type = derived.frame_type.value();
			let id = derived.id.to_string();
			assert_eq!((frame_type.as_str(), id.as_str()), ("colony-leaf", "key"));
			Ok(())
		}
		cases {
			id_first => parse_quote! {
				#[storable(frame_type = "colony-leaf")]
				struct Leaf { #[storable(id)] key: RowId, colony: String }
			},
			/// Other attributes stay out of the read, and an id may follow a plain field.
			id_after_a_documented_field => parse_quote! {
				/// A leaf.
				#[derive(Clone)]
				#[storable(frame_type = "colony-leaf")]
				#[allow(dead_code)]
				struct Leaf {
					/// The colony.
					#[allow(dead_code)]
					colony: String,
					/// The key.
					#[storable(id)]
					#[allow(dead_code)]
					key: RowId,
				}
			},
		}
	}

	tightbeam::tb_cases! {
		fn a_struct_is_admitted_when_it_says_so((input, admitted): (DeriveInput, bool)) -> Result<()> {
			assert_eq!(StorableImpl::try_from(&input)?.admitted, admitted);
			Ok(())
		}
		cases {
			unmarked => (
				parse_quote! { #[storable(frame_type = "colony-leaf")] struct Leaf { #[storable(id)] id: RowId } },
				false,
			),
			beside_the_frame_type => (
				parse_quote! { #[storable(frame_type = "colony-leaf", admitted)] struct Leaf { #[storable(id)] id: RowId } },
				true,
			),
			/// A mark of its own attribute reads the same.
			in_an_attribute_of_its_own => (
				parse_quote! {
					#[storable(admitted)]
					#[storable(frame_type = "colony-leaf")]
					struct Leaf { #[storable(id)] id: RowId }
				},
				true,
			),
		}
	}

	#[test]
	fn a_raw_type_name_records_its_name_without_the_prefix() -> Result<()> {
		let input: DeriveInput = parse_quote! {
			#[storable(frame_type = "colony-leaf")]
			struct r#Leaf {
				#[storable(id)]
				id: RowId,
			}
		};

		let derived = StorableImpl::try_from(&input)?;
		assert_eq!(derived.name.value(), "Leaf");
		Ok(())
	}

	tightbeam::tb_cases! {
		fn a_storable_outside_the_grammar_is_refused((input, message): (DeriveInput, &'static str)) {
			let refusal = StorableImpl::try_from(&input).err().map(|error| error.to_string());
			assert_eq!(refusal.as_deref(), Some(message));
		}
		cases {
			generic => (
				parse_quote! { #[storable(frame_type = "colony-leaf")] struct Leaf<T> { #[storable(id)] id: RowId, value: T } },
				STORABLE_GENERIC,
			),
			an_enum => (
				parse_quote! { #[storable(frame_type = "colony-leaf")] enum Leaf { One } },
				STORABLE_SHAPE,
			),
			a_union => (
				parse_quote! { #[storable(frame_type = "colony-leaf")] union Leaf { id: u8 } },
				STORABLE_SHAPE,
			),
			tuple_struct => (
				parse_quote! { #[storable(frame_type = "colony-leaf")] struct Leaf(RowId); },
				STORABLE_SHAPE,
			),
			unit_struct => (
				parse_quote! { #[storable(frame_type = "colony-leaf")] struct Leaf; },
				STORABLE_SHAPE,
			),
			no_frame_type => (
				parse_quote! { struct Leaf { #[storable(id)] id: RowId } },
				NO_FRAME_TYPE,
			),
			second_frame_type => (
				parse_quote! {
					#[storable(frame_type = "colony-leaf")]
					#[storable(frame_type = "colony-seed")]
					struct Leaf { #[storable(id)] id: RowId }
				},
				SECOND_FRAME_TYPE,
			),
			frame_type_no_string => (
				parse_quote! { #[storable(frame_type = 7)] struct Leaf { #[storable(id)] id: RowId } },
				"expected string literal",
			),
			unknown_struct_key => (
				parse_quote! { #[storable(frame_type = "colony-leaf", chained)] struct Leaf { #[storable(id)] id: RowId } },
				UNKNOWN_STRUCT_KEY,
			),
			second_admitted => (
				parse_quote! { #[storable(frame_type = "colony-leaf", admitted, admitted)] struct Leaf { #[storable(id)] id: RowId } },
				SECOND_ADMITTED,
			),
			id_on_the_struct => (
				parse_quote! { #[storable(frame_type = "colony-leaf", id)] struct Leaf { #[storable(id)] id: RowId } },
				ID_ON_STRUCT,
			),
			no_id_field => (
				parse_quote! { #[storable(frame_type = "colony-leaf")] struct Leaf { id: RowId } },
				NO_ID_FIELD,
			),
			two_id_fields => (
				parse_quote! {
					#[storable(frame_type = "colony-leaf")]
					struct Leaf { #[storable(id)] id: RowId, #[storable(id)] other: RowId }
				},
				SECOND_ID_FIELD,
			),
			second_id_on_one_field => (
				parse_quote! { #[storable(frame_type = "colony-leaf")] struct Leaf { #[storable(id, id)] id: RowId } },
				SECOND_ID_ON_FIELD,
			),
			frame_type_on_a_field => (
				parse_quote! {
					#[storable(frame_type = "colony-leaf")]
					struct Leaf { #[storable(id, frame_type = "colony-seed")] id: RowId }
				},
				FRAME_TYPE_ON_FIELD,
			),
			admitted_on_a_field => (
				parse_quote! { #[storable(frame_type = "colony-leaf")] struct Leaf { #[storable(id, admitted)] id: RowId } },
				ADMITTED_ON_FIELD,
			),
			unknown_field_key => (
				parse_quote! { #[storable(frame_type = "colony-leaf")] struct Leaf { #[storable(key)] id: RowId } },
				UNKNOWN_FIELD_KEY,
			),
		}
	}

	tightbeam::tb_cases! {
		fn a_unit_struct_with_a_list_is_a_catalog(input: DeriveInput) -> Result<()> {
			let derived = CatalogImpl::try_from(&input)?;
			let spelled: Vec<(String, Option<String>)> = derived
				.listed
				.iter()
				.map(|entry| (Listed::spell(&entry.path), entry.field.as_ref().map(ToString::to_string)))
				.collect();
			assert_eq!(spelled, [(String::from("Leaf"), None), (String::from("crate::Seed"), None)]);
			Ok(())
		}
		cases {
			list_alone => parse_quote! { #[catalog(Leaf, crate::Seed)] struct Colony; },
			/// Other attributes stay out of the read.
			among_other_attributes => parse_quote! {
				/// A colony.
				#[derive(Clone)]
				#[catalog(Leaf, crate::Seed)]
				#[allow(dead_code)]
				struct Colony;
			},
		}
	}

	tightbeam::tb_cases! {
		fn a_catalog_outside_the_grammar_is_refused((input, message): (DeriveInput, &'static str)) {
			let refusal = CatalogImpl::try_from(&input).err().map(|error| error.to_string());
			assert_eq!(refusal.as_deref(), Some(message));
		}
		cases {
			generic => (
				parse_quote! { #[catalog(Leaf)] struct Colony<const N: usize>; },
				CATALOG_GENERIC,
			),
			named_fields => (
				parse_quote! { #[catalog(Leaf)] struct Colony { inner: u8 } },
				CATALOG_SHAPE,
			),
			tuple_struct => (
				parse_quote! { #[catalog(Leaf)] struct Colony(u8); },
				CATALOG_SHAPE,
			),
			an_enum => (
				parse_quote! { #[catalog(Leaf)] enum Colony { One } },
				CATALOG_SHAPE,
			),
			no_list => (
				parse_quote! { struct Colony; },
				NO_LIST,
			),
			second_list => (
				parse_quote! { #[catalog(Leaf)] #[catalog(Seed)] struct Colony; },
				SECOND_LIST,
			),
			empty_list => (
				parse_quote! { #[catalog()] struct Colony; },
				EMPTY_LIST,
			),
			type_listed_twice => (
				parse_quote! { #[catalog(Leaf, Seed, Leaf)] struct Colony; },
				TYPE_TWICE,
			),
			/// A type listed with and without its mark is one type.
			type_listed_twice_with_a_mark => (
				parse_quote! { #[catalog(Leaf, Leaf(admitted))] struct Colony; },
				TYPE_TWICE,
			),
			generic_type => (
				parse_quote! { #[catalog(Leaf<u8>)] struct Colony; },
				"expected `,`",
			),
			unknown_mark => (
				parse_quote! { #[catalog(Leaf(chained))] struct Colony; },
				UNKNOWN_MARK,
			),
			second_mark => (
				parse_quote! { #[catalog(Leaf(admitted, admitted))] struct Colony; },
				UNKNOWN_MARK,
			),
		}
	}

	tightbeam::tb_cases! {
		fn an_admissions_field_that_no_type_takes_is_refused((input, message): (DeriveInput, &'static str)) {
			let refusal = CatalogImpl::try_from(&input).err().map(|error| error.to_string());
			assert_eq!(refusal.as_deref(), Some(message));
		}
		cases {
			two_admitted_types_of_one_name => (
				parse_quote! { #[catalog(hive::Leaf(admitted), bark::Leaf(admitted))] struct Colony; },
				"two admitted types of a Catalog give the admissions field `leaf`, so list `bark::Leaf` under another name, as with `use bark::Leaf as ...;`",
			),
			a_keyword_that_no_raw_identifier_spells => (
				parse_quote! { #[catalog(hive::Crate(admitted))] struct Colony; },
				"the admitted type `hive::Crate` gives the admissions field `crate`, a keyword that no identifier spells, so list it under another name, as with `use hive::Crate as ...;`",
			),
			/// A type name in capitals reads as one word.
			an_acronym_of_a_keyword => (
				parse_quote! { #[catalog(SELF(admitted))] struct Colony; },
				"the admitted type `SELF` gives the admissions field `self`, a keyword that no identifier spells, so list it under another name, as with `use SELF as ...;`",
			),
		}
	}

	tightbeam::tb_cases! {
		fn an_admitted_type_names_its_field((input, fields): (DeriveInput, &'static [&'static str])) -> Result<()> {
			let derived = CatalogImpl::try_from(&input)?;
			let named: Vec<String> = derived.listed.iter().filter_map(|entry| entry.field.as_ref().map(ToString::to_string)).collect();
			assert_eq!(named, fields);
			Ok(())
		}
		cases {
			plain => (parse_quote! { #[catalog(Leaf(admitted), Seed)] struct Colony; }, &["r#leaf"]),
			by_its_last_segment => (parse_quote! { #[catalog(crate::hive::HiveLeaf(admitted))] struct Colony; }, &["r#hive_leaf"]),
			raw_name => (parse_quote! { #[catalog(r#Leaf(admitted))] struct Colony; }, &["r#leaf"]),
			keyword => (parse_quote! { #[catalog(Match(admitted))] struct Colony; }, &["r#match"]),
			/// A keyword of the 2024 edition alone, which the parser takes as a name.
			keyword_of_a_later_edition => (parse_quote! { #[catalog(Gen(admitted))] struct Colony; }, &["r#gen"]),
			/// A type of the same name, not admitted, gives no field.
			beside_a_namesake_not_admitted => (parse_quote! { #[catalog(hive::Leaf(admitted), bark::Leaf)] struct Colony; }, &["r#leaf"]),
		}
	}

	tightbeam::tb_cases! {
		fn a_type_name_reads_in_snake_case((name, snake): (&'static str, &'static str)) {
			assert_eq!(Listed::snake_case(name), snake);
		}
		cases {
			one_word => ("Leaf", "leaf"),
			two_words => ("HiveLeaf", "hive_leaf"),
			acronym_then_word => ("HTTPServer", "http_server"),
			word_then_acronym => ("LeafID", "leaf_id"),
			digit_then_word => ("V2Block", "v2_block"),
			trailing_digit => ("Block2", "block2"),
			underscored => ("Hive_Leaf", "hive_leaf"),
			lowercase => ("leaf", "leaf"),
		}
	}
}
