//! Clean-room XML DOM and iterative `quick-xml` parser/serializer with strict anti-DoS and
//! anti-XXE (`<!DOCTYPE>`-free) guards for `NetRoot` payloads and future save import.

use quick_xml::XmlVersion;
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::reader::Reader;
use quick_xml::writer::Writer;

use super::{NetcodeError, XmlLimits};

/// Single XML attribute (`name="value"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlAttribute {
    /// Attribute name (including optional namespace prefix such as `xmlns:xsi`).
    pub name: String,
    /// Unescaped UTF-8 attribute value.
    pub value: String,
}

/// Child node of an [`XmlElement`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlNode {
    /// Nested child element.
    Element(XmlElement),
    /// Unescaped UTF-8 text content.
    Text(String),
}

/// Clean-room structured XML element node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlElement {
    /// Element tag name (e.g. `"Farmer"`, `"GameLocation"`).
    pub name: String,
    /// Ordered XML attributes on this element.
    pub attributes: Vec<XmlAttribute>,
    /// Ordered child elements and text nodes.
    pub children: Vec<XmlNode>,
}

impl XmlElement {
    /// Creates an empty element with the given tag `name`.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            attributes: Vec::new(),
            children: Vec::new(),
        }
    }

    /// Appends an attribute and returns `self`.
    #[must_use]
    pub fn with_attr(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.push(XmlAttribute {
            name: name.into(),
            value: value.into(),
        });
        self
    }

    /// Appends a child element and returns `self`.
    #[must_use]
    pub fn with_child(mut self, child: Self) -> Self {
        self.children.push(XmlNode::Element(child));
        self
    }

    /// Appends a text node (coalescing with an immediately preceding text node) and returns `self`.
    #[must_use]
    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        let text = text.into();
        if let Some(XmlNode::Text(existing)) = self.children.last_mut() {
            existing.push_str(&text);
        } else if !text.is_empty() {
            self.children.push(XmlNode::Text(text));
        }
        self
    }

    /// Appends a simple child element containing text `<name>text</name>` and returns `self`.
    #[must_use]
    pub fn with_text_child(self, name: impl Into<String>, text: impl Into<String>) -> Self {
        self.with_child(Self::new(name).with_text(text))
    }

    /// Returns the first attribute value matching `name`, if present.
    #[must_use]
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|a| a.name == name)
            .map(|a| a.value.as_str())
    }

    /// Returns the first direct child element matching tag `name`, if present.
    #[must_use]
    pub fn child(&self, name: &str) -> Option<&Self> {
        self.children.iter().find_map(|node| match node {
            XmlNode::Element(elem) if elem.name == name => Some(elem),
            _ => None,
        })
    }

    /// Iterates over all direct child elements with tag `name`.
    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Self> {
        self.children.iter().filter_map(move |node| match node {
            XmlNode::Element(elem) if elem.name == name => Some(elem),
            _ => None,
        })
    }

    /// Concatenates all direct [`XmlNode::Text`] children into a single string.
    #[must_use]
    pub fn text_content(&self) -> String {
        let mut out = String::new();
        for node in &self.children {
            if let XmlNode::Text(text) = node {
                out.push_str(text);
            }
        }
        out
    }
}

/// Validates that `name` is a safe, well-formed XML tag or attribute name (no whitespace, control
/// characters, quotes, or XML markup delimiters).
///
/// # Errors
///
/// Returns [`NetcodeError::XmlInvalidName`] if `name` is empty or contains invalid characters.
pub fn validate_xml_name(name: &str) -> Result<(), NetcodeError> {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err(NetcodeError::XmlInvalidName {
            name: name.to_owned(),
        });
    };
    if !is_xml_name_start_char(first) || !chars.all(is_xml_name_char) {
        return Err(NetcodeError::XmlInvalidName {
            name: name.to_owned(),
        });
    }
    Ok(())
}

fn is_xml_name_start_char(c: char) -> bool {
    c == ':' || c == '_' || c.is_alphabetic()
}

fn is_xml_name_char(c: char) -> bool {
    is_xml_name_start_char(c) || c.is_ascii_digit() || c == '-' || c == '.'
}

/// Iteratively parses a UTF-8 XML document into `(root_element, had_xml_declaration)` under strict
/// [`XmlLimits`] and without allowing `<!DOCTYPE>` or custom entities.
pub(crate) fn parse_xml_document(
    xml: &str,
    limits: XmlLimits,
) -> Result<(XmlElement, bool), NetcodeError> {
    if xml.len() > limits.max_xml_bytes() {
        return Err(NetcodeError::XmlTooLarge {
            len: xml.len(),
            max: limits.max_xml_bytes(),
        });
    }
    if xml.contains('\0') {
        return Err(NetcodeError::XmlMalformed {
            message: "XML 1.0 forbids NUL (U+0000) characters".to_owned(),
        });
    }

    let mut reader = Reader::from_str(xml);
    reader.config_mut().check_end_names = true;

    let mut stack: Vec<XmlElement> = Vec::new();
    let mut root: Option<XmlElement> = None;
    let mut had_decl = false;
    let mut element_count = 0usize;

    loop {
        let event = reader
            .read_event()
            .map_err(|err| NetcodeError::XmlMalformed {
                message: err.to_string(),
            })?;
        match event {
            Event::Decl(_) => {
                if had_decl || !stack.is_empty() || root.is_some() {
                    return Err(NetcodeError::XmlMalformed {
                        message: "duplicate or misplaced XML declaration".to_owned(),
                    });
                }
                had_decl = true;
            }
            Event::DocType(_) => return Err(NetcodeError::XmlDocTypeForbidden),
            Event::Start(start) => {
                let elem =
                    parse_start_element(&start, stack.len() + 1, &mut element_count, limits)?;
                stack.push(elem);
            }
            Event::Empty(start) => {
                let elem =
                    parse_start_element(&start, stack.len() + 1, &mut element_count, limits)?;
                attach_completed_element(elem, &mut stack, &mut root)?;
            }
            Event::End(_) => {
                let Some(elem) = stack.pop() else {
                    return Err(NetcodeError::XmlMalformed {
                        message: "unexpected closing tag".to_owned(),
                    });
                };
                attach_completed_element(elem, &mut stack, &mut root)?;
            }
            Event::Text(text) => {
                let content = text.as_ref();
                if let Some(current) = stack.last_mut() {
                    append_bounded_text(current, content, limits.max_text_bytes())?;
                } else if !content.trim().is_empty() {
                    return Err(NetcodeError::XmlMalformed {
                        message: "unexpected text outside root XML element".to_owned(),
                    });
                }
            }
            Event::GeneralRef(entity) => {
                let Some(current) = stack.last_mut() else {
                    return Err(NetcodeError::XmlMalformed {
                        message: "entity reference outside root XML element".to_owned(),
                    });
                };
                let resolved = resolve_entity_ref(&entity)?;
                append_bounded_text(current, &resolved, limits.max_text_bytes())?;
            }
            Event::CData(cdata) => {
                let Some(current) = stack.last_mut() else {
                    return Err(NetcodeError::XmlMalformed {
                        message: "CDATA section outside root XML element".to_owned(),
                    });
                };
                append_bounded_text(current, cdata.as_ref(), limits.max_text_bytes())?;
            }
            Event::Comment(_) | Event::PI(_) => {}
            Event::Eof => break,
        }
    }

    if !stack.is_empty() {
        return Err(NetcodeError::XmlMalformed {
            message: "unclosed XML element before end of document".to_owned(),
        });
    }
    let Some(root_elem) = root else {
        return Err(NetcodeError::XmlMissingRoot);
    };
    Ok((root_elem, had_decl))
}

fn parse_start_element(
    start: &BytesStart<'_>,
    depth: usize,
    element_count: &mut usize,
    limits: XmlLimits,
) -> Result<XmlElement, NetcodeError> {
    if depth > limits.max_depth() {
        return Err(NetcodeError::XmlDepthExceeded {
            depth,
            max: limits.max_depth(),
        });
    }
    *element_count = element_count.saturating_add(1);
    if *element_count > limits.max_elements() {
        return Err(NetcodeError::XmlTooManyElements {
            count: *element_count,
            max: limits.max_elements(),
        });
    }

    let name = start.name().as_ref().to_owned();
    validate_xml_name(&name)?;

    let mut attributes = Vec::new();
    for attr_res in start.attributes() {
        let attr = attr_res.map_err(|err| NetcodeError::XmlMalformed {
            message: err.to_string(),
        })?;
        if attributes.len() >= limits.max_attributes_per_element() {
            return Err(NetcodeError::XmlTooManyAttributes {
                count: attributes.len() + 1,
                max: limits.max_attributes_per_element(),
            });
        }
        let attr_name = attr.key.as_ref().to_owned();
        validate_xml_name(&attr_name)?;
        let value = attr
            .normalized_value_with(
                XmlVersion::Explicit1_0,
                1,
                quick_xml::escape::resolve_xml_entity,
            )
            .map_err(|err| NetcodeError::XmlMalformed {
                message: err.to_string(),
            })?
            .into_owned();
        if value.len() > limits.max_text_bytes() {
            return Err(NetcodeError::XmlTextTooLarge {
                len: value.len(),
                max: limits.max_text_bytes(),
            });
        }
        if value.contains('\0') {
            return Err(NetcodeError::XmlMalformed {
                message: "XML 1.0 forbids NUL (U+0000) in attribute values".to_owned(),
            });
        }
        attributes.push(XmlAttribute {
            name: attr_name,
            value,
        });
    }

    Ok(XmlElement {
        name,
        attributes,
        children: Vec::new(),
    })
}

fn attach_completed_element(
    elem: XmlElement,
    stack: &mut [XmlElement],
    root: &mut Option<XmlElement>,
) -> Result<(), NetcodeError> {
    if let Some(parent) = stack.last_mut() {
        parent.children.push(XmlNode::Element(elem));
        Ok(())
    } else if root.is_some() {
        Err(NetcodeError::XmlMultipleRoots)
    } else {
        *root = Some(elem);
        Ok(())
    }
}

fn append_bounded_text(
    element: &mut XmlElement,
    chunk: &str,
    max_text_bytes: usize,
) -> Result<(), NetcodeError> {
    if chunk.is_empty() {
        return Ok(());
    }
    if let Some(XmlNode::Text(existing)) = element.children.last_mut() {
        let new_len = existing.len().saturating_add(chunk.len());
        if new_len > max_text_bytes {
            return Err(NetcodeError::XmlTextTooLarge {
                len: new_len,
                max: max_text_bytes,
            });
        }
        existing.push_str(chunk);
    } else {
        if chunk.len() > max_text_bytes {
            return Err(NetcodeError::XmlTextTooLarge {
                len: chunk.len(),
                max: max_text_bytes,
            });
        }
        element.children.push(XmlNode::Text(chunk.to_owned()));
    }
    Ok(())
}

fn resolve_entity_ref(entity: &quick_xml::events::BytesRef<'_>) -> Result<String, NetcodeError> {
    let raw = entity.as_ref();
    if let Some(standard) = match raw {
        "lt" => Some("<"),
        "gt" => Some(">"),
        "amp" => Some("&"),
        "quot" => Some("\""),
        "apos" => Some("'"),
        _ => None,
    } {
        return Ok(standard.to_owned());
    }

    if raw.starts_with('#') {
        return match entity.resolve_char_ref() {
            Ok(Some('\0')) => Err(NetcodeError::XmlMalformed {
                message: "XML 1.0 forbids NUL (&#0;) character references".to_owned(),
            }),
            Ok(Some(ch)) => Ok(ch.to_string()),
            Ok(None) => Err(NetcodeError::XmlUnknownEntity {
                entity: raw.to_owned(),
            }),
            Err(err) => Err(NetcodeError::XmlMalformed {
                message: err.to_string(),
            }),
        };
    }

    Err(NetcodeError::XmlUnknownEntity {
        entity: raw.to_owned(),
    })
}

enum WriteStep<'a> {
    Element { elem: &'a XmlElement, depth: usize },
    Text(&'a str),
    EndTag(&'a str),
}

/// Iteratively serializes an [`XmlElement`] tree to UTF-8 XML using `quick-xml`, enforcing
/// [`XmlLimits`] and XML name validity.
pub(crate) fn write_xml_document(
    root: &XmlElement,
    include_xml_declaration: bool,
    limits: XmlLimits,
) -> Result<String, NetcodeError> {
    let mut writer = Writer::new(Vec::new());
    if include_xml_declaration {
        writer
            .write_event(Event::Decl(BytesDecl::new("1.0", Some("utf-8"), None)))
            .map_err(|err| NetcodeError::XmlMalformed {
                message: err.to_string(),
            })?;
    }

    let mut element_count = 0usize;
    let mut stack = vec![WriteStep::Element {
        elem: root,
        depth: 1,
    }];

    while let Some(step) = stack.pop() {
        match step {
            WriteStep::Element { elem, depth } => {
                write_element_step(
                    elem,
                    depth,
                    &mut element_count,
                    limits,
                    &mut writer,
                    &mut stack,
                )?;
            }
            WriteStep::Text(text) => {
                if text.len() > limits.max_text_bytes() {
                    return Err(NetcodeError::XmlTextTooLarge {
                        len: text.len(),
                        max: limits.max_text_bytes(),
                    });
                }
                if text.contains('\0') {
                    return Err(NetcodeError::XmlMalformed {
                        message: "XML 1.0 forbids NUL (U+0000) characters in text".to_owned(),
                    });
                }
                writer
                    .write_event(Event::Text(BytesText::new(text)))
                    .map_err(|err| NetcodeError::XmlMalformed {
                        message: err.to_string(),
                    })?;
            }
            WriteStep::EndTag(name) => {
                writer
                    .write_event(Event::End(BytesEnd::new(name)))
                    .map_err(|err| NetcodeError::XmlMalformed {
                        message: err.to_string(),
                    })?;
            }
        }

        if writer.get_ref().len() > limits.max_xml_bytes() {
            return Err(NetcodeError::XmlTooLarge {
                len: writer.get_ref().len(),
                max: limits.max_xml_bytes(),
            });
        }
    }

    let bytes = writer.into_inner();
    if bytes.len() > limits.max_xml_bytes() {
        return Err(NetcodeError::XmlTooLarge {
            len: bytes.len(),
            max: limits.max_xml_bytes(),
        });
    }
    String::from_utf8(bytes).map_err(|err| NetcodeError::XmlInvalidUtf8(err.utf8_error()))
}

fn write_element_step<'a>(
    elem: &'a XmlElement,
    depth: usize,
    element_count: &mut usize,
    limits: XmlLimits,
    writer: &mut Writer<Vec<u8>>,
    stack: &mut Vec<WriteStep<'a>>,
) -> Result<(), NetcodeError> {
    if depth > limits.max_depth() {
        return Err(NetcodeError::XmlDepthExceeded {
            depth,
            max: limits.max_depth(),
        });
    }
    *element_count = element_count.saturating_add(1);
    if *element_count > limits.max_elements() {
        return Err(NetcodeError::XmlTooManyElements {
            count: *element_count,
            max: limits.max_elements(),
        });
    }
    if elem.attributes.len() > limits.max_attributes_per_element() {
        return Err(NetcodeError::XmlTooManyAttributes {
            count: elem.attributes.len(),
            max: limits.max_attributes_per_element(),
        });
    }

    validate_xml_name(&elem.name)?;
    let mut start = BytesStart::new(elem.name.as_str());
    for (idx, attr) in elem.attributes.iter().enumerate() {
        validate_xml_name(&attr.name)?;
        if elem.attributes[..idx]
            .iter()
            .any(|prev| prev.name == attr.name)
        {
            return Err(NetcodeError::XmlMalformed {
                message: format!("duplicate XML attribute `{}`", attr.name),
            });
        }
        if attr.value.contains('\0') {
            return Err(NetcodeError::XmlMalformed {
                message: format!(
                    "XML 1.0 forbids NUL character (U+0000) in attribute `{}`",
                    attr.name
                ),
            });
        }
        if attr.value.len() > limits.max_text_bytes() {
            return Err(NetcodeError::XmlTextTooLarge {
                len: attr.value.len(),
                max: limits.max_text_bytes(),
            });
        }
        start.push_attribute((attr.name.as_str(), attr.value.as_str()));
    }

    if elem.children.is_empty() {
        writer
            .write_event(Event::Empty(start))
            .map_err(|err| NetcodeError::XmlMalformed {
                message: err.to_string(),
            })?;
    } else {
        writer
            .write_event(Event::Start(start))
            .map_err(|err| NetcodeError::XmlMalformed {
                message: err.to_string(),
            })?;
        stack.push(WriteStep::EndTag(elem.name.as_str()));
        for child in elem.children.iter().rev() {
            match child {
                XmlNode::Element(child_elem) => stack.push(WriteStep::Element {
                    elem: child_elem,
                    depth: depth + 1,
                }),
                XmlNode::Text(text) => stack.push(WriteStep::Text(text.as_str())),
            }
        }
    }
    Ok(())
}
