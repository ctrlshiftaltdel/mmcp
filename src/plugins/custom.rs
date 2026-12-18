use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use rmcp::model::{JsonObject, Tool, ToolAnnotations};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::targets::shell_single_quote;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomToolArg {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(rename = "type", default = "default_arg_type")]
    pub arg_type: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub default: Option<Value>,
}

fn default_arg_type() -> String {
    "string".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomToolDef {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub command: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub destructive: Option<bool>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(rename = "async", default)]
    pub run_async: bool,
    #[serde(default)]
    pub args: Vec<CustomToolArg>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CustomToolFile {
    Multiple { tools: Vec<CustomToolDef> },
    Single(CustomToolDef),
}

impl CustomToolDef {
    pub fn to_mcp_tool(&self) -> Tool {
        let mut properties = Map::new();
        let mut required = Vec::new();

        for arg in &self.args {
            let mut prop = Map::new();
            let json_type = match arg.arg_type.as_str() {
                "integer" | "int" => "integer",
                "number" | "float" => "number",
                "boolean" | "bool" => "boolean",
                _ => "string",
            };
            prop.insert("type".to_string(), Value::String(json_type.to_string()));
            if let Some(desc) = &arg.description {
                prop.insert("description".to_string(), Value::String(desc.clone()));
            }
            if let Some(def) = &arg.default {
                prop.insert("default".to_string(), def.clone());
            }
            properties.insert(arg.name.clone(), Value::Object(prop));
            if arg.required {
                required.push(Value::String(arg.name.clone()));
            }
        }

        let mut schema = JsonObject::new();
        schema.insert("type".to_string(), Value::String("object".to_string()));
        schema.insert("properties".to_string(), Value::Object(properties));
        if !required.is_empty() {
            schema.insert("required".to_string(), Value::Array(required));
        }

        let destructive = self.destructive.unwrap_or(!self.read_only);
        let annotations = ToolAnnotations::new()
            .read_only(self.read_only)
            .destructive(destructive);

        let desc = if self.description.is_empty() {
            format!("Custom YAML tool: {}", self.name)
        } else {
            self.description.clone()
        };

        Tool::new(self.name.clone(), desc, Arc::new(schema)).with_annotations(annotations)
    }

    /// Renders the command template by substituting `{{arg}}` (shell-escaped)
    /// and `{{raw:arg}}` (unquoted) placeholders.
    pub fn render_command(&self, provided: Option<&JsonObject>) -> Result<String> {
        let mut rendered = self.command.clone();
        for arg in &self.args {
            let val = provided
                .and_then(|map| map.get(&arg.name))
                .cloned()
                .or_else(|| arg.default.clone());

            let val = match val {
                Some(v) => v,
                None if arg.required => {
                    bail!(
                        "missing required argument '{}' for tool '{}'",
                        arg.name,
                        self.name
                    );
                }
                None => Value::String(String::new()),
            };

            let raw_str = match val {
                Value::String(s) => s,
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                Value::Null => String::new(),
                other => other.to_string(),
            };

            let raw_placeholder = format!("{{{{raw:{}}}}}", arg.name);
            let quoted_placeholder = format!("{{{{{}}}}}", arg.name);

            rendered = rendered.replace(&raw_placeholder, &raw_str);
            rendered = rendered.replace(&quoted_placeholder, &shell_single_quote(&raw_str));
        }
        Ok(rendered)
    }
}

/// Loads all declarative YAML tool definitions from `dir` (`*.yaml` and `*.yml`).
/// If `dir` does not exist, returns an empty map without error.
pub fn load_custom_tools(dir: &Path) -> Result<BTreeMap<String, CustomToolDef>> {
    let mut tools = BTreeMap::new();
    if !dir.exists() {
        return Ok(tools);
    }

    let mut paths = Vec::new();
    for entry in
        std::fs::read_dir(dir).with_context(|| format!("failed to read {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.is_file()
            && let Some(ext) = path.extension().and_then(|e| e.to_str())
            && matches!(ext.to_ascii_lowercase().as_str(), "yaml" | "yml")
        {
            paths.push(path);
        }
    }
    paths.sort();

    for path in paths {
        let content = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read custom tool file {}", path.display()))?;
        if content.trim().is_empty() {
            continue;
        }
        let parsed: CustomToolFile = serde_yaml::from_str(&content)
            .with_context(|| format!("failed to parse custom tool YAML {}", path.display()))?;

        let defs = match parsed {
            CustomToolFile::Multiple { tools } => tools,
            CustomToolFile::Single(def) => vec![def],
        };

        for def in defs {
            if def.name.trim().is_empty() {
                bail!("custom tool in {} has an empty name", path.display());
            }
            if def.command.trim().is_empty() {
                bail!(
                    "custom tool '{}' in {} has an empty command",
                    def.name,
                    path.display()
                );
            }
            tools.insert(def.name.clone(), def);
        }
    }

    Ok(tools)
}
