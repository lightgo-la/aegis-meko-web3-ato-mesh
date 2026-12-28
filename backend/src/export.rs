use std::fmt::Write as _;

use serde::Serialize;

use crate::models::{AgentDecision, AttackCaseComparison, BenchmarkRun};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    Csv,
    Json,
    Xml,
    Txt,
    Pdf,
}

impl ExportFormat {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "csv" => Some(Self::Csv),
            "json" => Some(Self::Json),
            "xml" => Some(Self::Xml),
            "txt" | "text" => Some(Self::Txt),
            "pdf" => Some(Self::Pdf),
            _ => None,
        }
    }

    pub fn ext(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Json => "json",
            Self::Xml => "xml",
            Self::Txt => "txt",
            Self::Pdf => "pdf",
        }
    }

    pub fn content_type(self) -> &'static str {
        match self {
            Self::Csv => "text/csv; charset=utf-8",
            Self::Json => "application/json; charset=utf-8",
            Self::Xml => "application/xml; charset=utf-8",
            Self::Txt => "text/plain; charset=utf-8",
            Self::Pdf => "application/pdf",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportScope {
    Full,
    Cases,
    Decisions,
}

impl ExportScope {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "full" | "all" | "audit" => Some(Self::Full),
            "cases" => Some(Self::Cases),
            "decisions" => Some(Self::Decisions),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Cases => "cases",
            Self::Decisions => "decisions",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ExportSummary {
    pub with_meko: Option<BenchmarkRun>,
    pub without_meko: Option<BenchmarkRun>,
    pub total_saved_usd: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditExportBundle {
    pub title: String,
    pub generated_at: String,
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<ExportSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cases: Option<Vec<AttackCaseComparison>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decisions: Option<Vec<AgentDecision>>,
}

fn push_csv_cell(out: &mut String, raw: &str, neutralize_formula: bool) {
    let mut sanitized = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\r' | '\n' => sanitized.push(' '),
            '\u{0000}'..='\u{0008}' | '\u{000B}' | '\u{000C}' | '\u{000E}'..='\u{001F}' => {}
            other => sanitized.push(other),
        }
    }

    let first_sig = sanitized.trim_start_matches(' ').chars().next();
    let needs_prefix =
        neutralize_formula && matches!(first_sig, Some('=' | '+' | '-' | '@' | '\t'));
    let needs_quotes = sanitized.contains([',', '"', '\t'])
        || (needs_prefix && sanitized.starts_with(' '));

    if !needs_quotes {
        if needs_prefix {
            out.push('\'');
        }
        out.push_str(&sanitized);
        return;
    }

    out.push('"');
    if needs_prefix {
        out.push('\'');
    }
    for ch in sanitized.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
}

fn push_xml_escaped(out: &mut String, raw: &str) {
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(ch),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
}

pub fn render_csv(bundle: &AuditExportBundle, scope: ExportScope) -> String {
    let est_rows = bundle.cases.as_ref().map_or(0, Vec::len)
        + bundle.decisions.as_ref().map_or(0, Vec::len)
        + 4;
    let mut out = String::with_capacity(est_rows * 160);

    match scope {
        ExportScope::Cases => {
            out.push_str("attack_case_id,scenario_tag,victim_user_id,victim_handle,total_steps,at_risk_usd,without_meko_decision,without_meko_step,with_meko_decision,with_meko_step,steps_earlier_with_meko,saved_usd");
            for c in bundle.cases.as_deref().unwrap_or(&[]) {
                out.push('\n');
                push_csv_cell(&mut out, &c.attack_case_id, true);
                out.push(',');
                push_csv_cell(&mut out, &c.scenario_tag, true);
                out.push(',');
                push_csv_cell(&mut out, &c.victim_user_id, true);
                out.push(',');
                push_csv_cell(&mut out, &c.victim_handle, true);
                let _ = write!(out, ",{},{:.2},", c.total_steps, c.at_risk_usd);
                push_csv_cell(&mut out, &c.without_meko_decision, true);
                out.push(',');
                if let Some(st) = c.without_meko_step {
                    let _ = write!(out, "{st}");
                }
                out.push(',');
                push_csv_cell(&mut out, &c.with_meko_decision, true);
                out.push(',');
                if let Some(st) = c.with_meko_step {
                    let _ = write!(out, "{st}");
                }
                let _ = write!(out, ",{},{:.2}", c.steps_earlier_with_meko, c.saved_usd);
            }
        }
        ExportScope::Decisions => {
            out.push_str("decision_id,run_id,seq_no,user_id,channel,agent_name,decision,risk_score,signal_saved,tokens_used,latency_ms,meko_conversation_id,meko_message_id,reason");
            for d in bundle.decisions.as_deref().unwrap_or(&[]) {
                out.push('\n');
                push_csv_cell(&mut out, &d.decision_id, true);
                out.push(',');
                push_csv_cell(&mut out, &d.run_id, true);
                let _ = write!(out, ",{},", d.seq_no);
                push_csv_cell(&mut out, &d.user_id, true);
                out.push(',');
                push_csv_cell(&mut out, &d.channel, true);
                out.push(',');
                push_csv_cell(&mut out, &d.agent_name, true);
                out.push(',');
                push_csv_cell(&mut out, &d.decision, true);
                let _ = write!(
                    out,
                    ",{},{},{},{},",
                    d.risk_score, d.signal_saved, d.tokens_used, d.latency_ms
                );
                push_csv_cell(&mut out, d.meko_conversation_id.as_deref().unwrap_or(""), true);
                out.push(',');
                push_csv_cell(&mut out, d.meko_message_id.as_deref().unwrap_or(""), true);
                out.push(',');
                push_csv_cell(&mut out, &d.reason, true);
            }
        }
        ExportScope::Full => {
            out.push_str("record_type,id,category_or_agent,user_id,verdict,score_or_rate,usd_or_tokens,without_meko,with_meko,lead_or_signals,detail");
            if let Some(ref s) = bundle.summary {
                if let Some(ref w) = s.with_meko {
                    let wo_caught = s
                        .without_meko
                        .as_ref()
                        .map(|r| format!("{}/{}", r.caught_before_takeover, r.total_attacks))
                        .unwrap_or_default();
                    let w_caught = format!("{}/{}", w.caught_before_takeover, w.total_attacks);
                    let detail = format!(
                        "tokens_with_meko={}, tokens_without_meko={}",
                        w.total_tokens,
                        s.without_meko.as_ref().map_or(0, |r| r.total_tokens)
                    );
                    out.push_str("\nSUMMARY,");
                    push_csv_cell(&mut out, &w.run_id, true);
                    let _ = write!(
                        out,
                        ",benchmark_ab,all_120_users,{:.2} steps early,{} FP,{:.2},",
                        w.avg_steps_early, w.false_positives, s.total_saved_usd
                    );
                    push_csv_cell(&mut out, &wo_caught, true);
                    out.push(',');
                    push_csv_cell(&mut out, &w_caught, true);
                    let _ = write!(out, ",{} signals,", w.signals_saved_to_meko);
                    push_csv_cell(&mut out, &detail, true);
                }
            }
            for c in bundle.cases.as_deref().unwrap_or(&[]) {
                out.push_str("\nCASE,");
                push_csv_cell(&mut out, &c.attack_case_id, true);
                out.push(',');
                push_csv_cell(&mut out, &c.scenario_tag, true);
                out.push(',');
                push_csv_cell(&mut out, &c.victim_handle, true);
                out.push(',');
                push_csv_cell(&mut out, &c.with_meko_decision, true);
                let _ = write!(
                    out,
                    ",{}/{},{:.2},",
                    c.with_meko_step.unwrap_or(c.total_steps),
                    c.total_steps,
                    c.saved_usd
                );
                push_csv_cell(&mut out, &c.without_meko_decision, true);
                out.push(',');
                push_csv_cell(&mut out, &c.with_meko_decision, true);
                let _ = write!(out, ",+{} steps,", c.steps_earlier_with_meko);
                push_csv_cell(&mut out, &format!("victim_id={}", c.victim_user_id), true);
            }
            for d in bundle.decisions.as_deref().unwrap_or(&[]) {
                out.push_str("\nDECISION,");
                push_csv_cell(&mut out, &d.decision_id, true);
                out.push(',');
                push_csv_cell(&mut out, &d.agent_name, true);
                out.push(',');
                push_csv_cell(&mut out, &d.user_id, true);
                out.push(',');
                push_csv_cell(&mut out, &d.decision, true);
                let _ = write!(out, ",{},{},,", d.risk_score, d.tokens_used);
                push_csv_cell(&mut out, &d.channel, true);
                let _ = write!(out, ",{},", d.signal_saved);
                push_csv_cell(&mut out, &d.reason, true);
            }
        }
    }

    out
}

fn push_tag(out: &mut String, indent: &str, tag: &str, value: &str) {
    out.push_str(indent);
    out.push('<');
    out.push_str(tag);
    out.push('>');
    push_xml_escaped(out, value);
    out.push_str("</");
    out.push_str(tag);
    out.push_str(">\n");
}

fn push_tag_display(out: &mut String, indent: &str, tag: &str, value: impl std::fmt::Display) {
    let _ = writeln!(out, "{indent}<{tag}>{value}</{tag}>");
}

fn push_run_xml(out: &mut String, tag: &str, run: &BenchmarkRun) {
    let _ = writeln!(out, "    <{tag}>");
    push_tag(out, "      ", "run_id", &run.run_id);
    push_tag(out, "      ", "mode", &run.mode);
    push_tag_display(out, "      ", "total_events", run.total_events);
    push_tag_display(out, "      ", "total_attacks", run.total_attacks);
    push_tag_display(out, "      ", "caught_before_takeover", run.caught_before_takeover);
    push_tag_display(out, "      ", "missed_takeovers", run.missed_takeovers);
    push_tag_display(out, "      ", "false_positives", run.false_positives);
    push_tag_display(out, "      ", "avg_steps_early", format_args!("{:.2}", run.avg_steps_early));
    push_tag_display(out, "      ", "total_tokens", run.total_tokens);
    push_tag_display(out, "      ", "avg_latency_ms", format_args!("{:.2}", run.avg_latency_ms));
    push_tag_display(out, "      ", "signals_saved_to_meko", run.signals_saved_to_meko);
    let _ = writeln!(out, "    </{tag}>");
}

pub fn render_xml(bundle: &AuditExportBundle) -> String {
    let mut out = String::with_capacity(8192);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<aegis_meko_export title=\"");
    push_xml_escaped(&mut out, &bundle.title);
    out.push_str("\" generated_at=\"");
    push_xml_escaped(&mut out, &bundle.generated_at);
    out.push_str("\" scope=\"");
    push_xml_escaped(&mut out, &bundle.scope);
    out.push_str("\">\n");

    if let Some(ref s) = bundle.summary {
        out.push_str("  <summary>\n");
        push_tag_display(&mut out, "    ", "total_saved_usd", format_args!("{:.2}", s.total_saved_usd));
        if let Some(ref w) = s.with_meko {
            push_run_xml(&mut out, "with_meko", w);
        }
        if let Some(ref wo) = s.without_meko {
            push_run_xml(&mut out, "without_meko", wo);
        }
        out.push_str("  </summary>\n");
    }

    if let Some(ref cases) = bundle.cases {
        let _ = writeln!(out, "  <cases count=\"{}\">", cases.len());
        for c in cases {
            out.push_str("    <case>\n");
            push_tag(&mut out, "      ", "attack_case_id", &c.attack_case_id);
            push_tag(&mut out, "      ", "scenario_tag", &c.scenario_tag);
            push_tag(&mut out, "      ", "victim_user_id", &c.victim_user_id);
            push_tag(&mut out, "      ", "victim_handle", &c.victim_handle);
            push_tag_display(&mut out, "      ", "total_steps", c.total_steps);
            push_tag_display(&mut out, "      ", "at_risk_usd", format_args!("{:.2}", c.at_risk_usd));
            push_tag(&mut out, "      ", "without_meko_decision", &c.without_meko_decision);
            if let Some(st) = c.without_meko_step {
                push_tag_display(&mut out, "      ", "without_meko_step", st);
            } else {
                out.push_str("      <without_meko_step></without_meko_step>\n");
            }
            push_tag(&mut out, "      ", "with_meko_decision", &c.with_meko_decision);
            if let Some(st) = c.with_meko_step {
                push_tag_display(&mut out, "      ", "with_meko_step", st);
            } else {
                out.push_str("      <with_meko_step></with_meko_step>\n");
            }
            push_tag_display(&mut out, "      ", "steps_earlier_with_meko", c.steps_earlier_with_meko);
            push_tag_display(&mut out, "      ", "saved_usd", format_args!("{:.2}", c.saved_usd));
            out.push_str("    </case>\n");
        }
        out.push_str("  </cases>\n");
    }

    if let Some(ref decs) = bundle.decisions {
        let _ = writeln!(out, "  <decisions count=\"{}\">", decs.len());
        for d in decs {
            out.push_str("    <decision>\n");
            push_tag(&mut out, "      ", "decision_id", &d.decision_id);
            push_tag(&mut out, "      ", "run_id", &d.run_id);
            push_tag_display(&mut out, "      ", "seq_no", d.seq_no);
            push_tag(&mut out, "      ", "user_id", &d.user_id);
            push_tag(&mut out, "      ", "channel", &d.channel);
            push_tag(&mut out, "      ", "agent_name", &d.agent_name);
            push_tag(&mut out, "      ", "verdict", &d.decision);
            push_tag_display(&mut out, "      ", "risk_score", d.risk_score);
            push_tag_display(&mut out, "      ", "signal_saved", d.signal_saved);
            push_tag_display(&mut out, "      ", "tokens_used", d.tokens_used);
            push_tag_display(&mut out, "      ", "latency_ms", d.latency_ms);
            push_tag(&mut out, "      ", "reason", &d.reason);
            out.push_str("    </decision>\n");
        }
        out.push_str("  </decisions>\n");
    }

    out.push_str("</aegis_meko_export>\n");
    out
}

#[derive(Clone, Debug)]
enum ReportLine {
    Section(String),
    SubHeading(String),
    Highlight(String),
    TableHeader(String),
    TableRow(String),
    Body(String),
    Divider,
    Blank,
}

fn sanitize_report_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\u{2014}' => out.push_str("--"),
            '\u{2013}' | '\u{2212}' => out.push('-'),
            '\u{2022}' | '\u{00B7}' => out.push('*'),
            '\u{2192}' => out.push_str("->"),
            '\u{2018}' | '\u{2019}' => out.push('\''),
            '\u{201C}' | '\u{201D}' => out.push('"'),
            '\r' | '\n' | '\t' => out.push(' '),
            c if (c as u32) < 0x20 => {}
            c if c.is_ascii() => out.push(c),
            _ => out.push('?'),
        }
    }
    out
}

fn wrap_text(text: &str, max_chars: usize) -> Vec<String> {
    let clean = sanitize_report_text(text);
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return vec![String::new()];
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in trimmed.split_whitespace() {
        if word.len() > max_chars {
            if !current.is_empty() {
                lines.push(std::mem::take(&mut current));
            }
            for chunk in word.as_bytes().chunks(max_chars) {
                lines.push(String::from_utf8_lossy(chunk).to_string());
            }
            continue;
        }
        if current.is_empty() {
            current.push_str(word);
        } else if current.len() + 1 + word.len() <= max_chars {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(std::mem::take(&mut current));
            current.push_str(word);
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

fn trunc_pad(raw: &str, width: usize) -> String {
    let mut clean = sanitize_report_text(raw);
    if clean.len() > width {
        clean.truncate(width.saturating_sub(2));
        clean.push_str("..");
        clean
    } else {
        clean.reserve(width - clean.len());
        for _ in clean.len()..width {
            clean.push(' ');
        }
        clean
    }
}

fn build_report_lines(bundle: &AuditExportBundle, scope: ExportScope) -> Vec<ReportLine> {
    let mut lines = Vec::new();

    if let Some(ref s) = bundle.summary {
        lines.push(ReportLine::Section(
            "1. EXECUTIVE BENCHMARK SUMMARY (A/B WITH VS WITHOUT MEKO)".to_string(),
        ));
        lines.push(ReportLine::Highlight(format!(
            "Total Web3 Treasury Saved: ${:.2} USD   |   Export Scope: {}",
            s.total_saved_usd,
            scope.as_str().to_uppercase()
        )));

        if let (Some(w), Some(wo)) = (&s.with_meko, &s.without_meko) {
            let token_factor = if w.total_tokens > 0 {
                wo.total_tokens as f64 / w.total_tokens as f64
            } else {
                1.0
            };
            lines.push(ReportLine::TableHeader(format!(
                "{} | {} | {}",
                trunc_pad("Metric", 28),
                trunc_pad("Without Meko (Baseline)", 24),
                trunc_pad("With Meko (Collective)", 24),
            )));
            let rows = [
                ("Benchmark Run ID", wo.run_id.clone(), w.run_id.clone()),
                (
                    "Caught Before Takeover",
                    format!("{}/{}", wo.caught_before_takeover, wo.total_attacks),
                    format!("{}/{}", w.caught_before_takeover, w.total_attacks),
                ),
                (
                    "Missed Takeovers",
                    wo.missed_takeovers.to_string(),
                    w.missed_takeovers.to_string(),
                ),
                (
                    "False Positives (FP)",
                    wo.false_positives.to_string(),
                    w.false_positives.to_string(),
                ),
                (
                    "Avg Steps Early Blocked",
                    format!("{:.2} steps", wo.avg_steps_early),
                    format!("{:.2} steps", w.avg_steps_early),
                ),
                (
                    "Total Tokens Consumed",
                    wo.total_tokens.to_string(),
                    format!("{} ({:.2}x reduction)", w.total_tokens, token_factor),
                ),
                (
                    "Avg Agent Latency",
                    format!("{:.1} ms", wo.avg_latency_ms),
                    format!("{:.1} ms", w.avg_latency_ms),
                ),
                (
                    "Signals Persisted to Meko",
                    wo.signals_saved_to_meko.to_string(),
                    w.signals_saved_to_meko.to_string(),
                ),
            ];
            for (k, v_wo, v_w) in rows {
                lines.push(ReportLine::TableRow(format!(
                    "{} | {} | {}",
                    trunc_pad(k, 28),
                    trunc_pad(&v_wo, 24),
                    trunc_pad(&v_w, 24),
                )));
            }
        } else if let Some(ref w) = s.with_meko {
            lines.push(ReportLine::Body(format!(
                "With Meko Run {}: {}/{} attacks prevented, {} FP, {:.2} avg steps early, {} tokens.",
                w.run_id,
                w.caught_before_takeover,
                w.total_attacks,
                w.false_positives,
                w.avg_steps_early,
                w.total_tokens
            )));
        }
        lines.push(ReportLine::Blank);
    }

    if let Some(ref cases) = bundle.cases {
        lines.push(ReportLine::Section(format!(
            "2. WEB3 ATO ATTACK CASE COMPARISON ({} CASES)",
            cases.len()
        )));
        lines.push(ReportLine::TableHeader(format!(
            "{} | {} | {} | {} | {} | {} | {}",
            trunc_pad("Case ID", 12),
            trunc_pad("Handle (.eth)", 15),
            trunc_pad("Scenario", 19),
            trunc_pad("No-Meko", 9),
            trunc_pad("Meko", 9),
            trunc_pad("Lead", 8),
            trunc_pad("Saved USD", 11),
        )));
        for c in cases {
            let wo_str = match c.without_meko_step {
                Some(st) => format!("{}@{st}", trunc_pad(&c.without_meko_decision, 4)),
                None => c.without_meko_decision.clone(),
            };
            let w_str = match c.with_meko_step {
                Some(st) => format!("{}@{st}", trunc_pad(&c.with_meko_decision, 5)),
                None => c.with_meko_decision.clone(),
            };
            lines.push(ReportLine::TableRow(format!(
                "{} | {} | {} | {} | {} | {} | {}",
                trunc_pad(&c.attack_case_id, 12),
                trunc_pad(&c.victim_handle, 15),
                trunc_pad(&c.scenario_tag, 19),
                trunc_pad(&wo_str, 9),
                trunc_pad(&w_str, 9),
                trunc_pad(&format!("+{} stp", c.steps_earlier_with_meko), 8),
                trunc_pad(&format!("${:.2}", c.saved_usd), 11),
            )));
        }
        lines.push(ReportLine::Blank);
    }

    if let Some(ref decs) = bundle.decisions {
        lines.push(ReportLine::Section(format!(
            "3. DECISION TRACE AUDIT LOG ({} RECORDS)",
            decs.len()
        )));
        for (idx, d) in decs.iter().enumerate() {
            lines.push(ReportLine::SubHeading(format!(
                "[#{}] {}  |  Seq #{}  |  {}  |  Score {}/100  |  Agent: {} ({})",
                idx + 1,
                d.decision_id,
                d.seq_no,
                d.decision,
                d.risk_score,
                d.agent_name,
                d.channel
            )));
            lines.push(ReportLine::TableRow(format!(
                "User: {}  |  Tokens: {}  |  Latency: {} ms  |  SignalSaved: {}  |  MekoConv: {}",
                d.user_id,
                d.tokens_used,
                d.latency_ms,
                d.signal_saved,
                d.meko_conversation_id.as_deref().unwrap_or("none")
            )));
            for wrapped in wrap_text(&format!("Rationale: {}", d.reason), 92) {
                lines.push(ReportLine::Body(wrapped));
            }
            if idx + 1 < decs.len() {
                lines.push(ReportLine::Divider);
            }
        }
    }

    lines
}

pub fn render_txt(bundle: &AuditExportBundle, scope: ExportScope) -> String {
    let mut out = String::with_capacity(8192);
    let rule = "=".repeat(96);
    let subrule = "-".repeat(96);

    out.push_str(&rule);
    out.push('\n');
    out.push_str(&format!("  {}\n", sanitize_report_text(&bundle.title)));
    out.push_str(&format!(
        "  Generated At: {}   |   Scope: {}\n",
        sanitize_report_text(&bundle.generated_at),
        bundle.scope.to_uppercase()
    ));
    out.push_str(&rule);
    out.push_str("\n\n");

    for line in build_report_lines(bundle, scope) {
        match line {
            ReportLine::Section(s) => {
                out.push_str(&s);
                out.push('\n');
                out.push_str(&subrule);
                out.push('\n');
            }
            ReportLine::SubHeading(s) | ReportLine::Highlight(s) => {
                out.push_str(&s);
                out.push('\n');
            }
            ReportLine::TableHeader(s) => {
                out.push_str(&s);
                out.push('\n');
                out.push_str(&subrule);
                out.push('\n');
            }
            ReportLine::TableRow(s) | ReportLine::Body(s) => {
                out.push_str(&s);
                out.push('\n');
            }
            ReportLine::Divider => {
                out.push_str(&subrule);
                out.push('\n');
            }
            ReportLine::Blank => out.push('\n'),
        }
    }

    out.push('\n');
    out.push_str(&rule);
    out.push('\n');
    out.push_str("  END OF AEGIS-MEKO AUDIT REPORT\n");
    out.push_str(&rule);
    out.push('\n');
    out
}

fn push_pdf_escaped(ops: &mut String, raw: &str) {
    for ch in raw.chars() {
        match ch {
            '\u{2014}' => ops.push_str("--"),
            '\u{2013}' | '\u{2212}' => ops.push('-'),
            '\u{2022}' | '\u{00B7}' => ops.push('*'),
            '\u{2192}' => ops.push_str("->"),
            '\u{2018}' | '\u{2019}' => ops.push('\''),
            '\u{201C}' | '\u{201D}' => ops.push('"'),
            '\r' | '\n' | '\t' => ops.push(' '),
            '\\' => ops.push_str("\\\\"),
            '(' => ops.push_str("\\("),
            ')' => ops.push_str("\\)"),
            c if (c as u32) < 0x20 => {}
            c if c.is_ascii() => ops.push(c),
            _ => ops.push('?'),
        }
    }
}

fn pdf_draw_text(
    ops: &mut String,
    font: &str,
    size: f32,
    x: f32,
    y: f32,
    rgb: (f32, f32, f32),
    text: &str,
) {
    let _ = write!(
        ops,
        "BT /{font} {size:.2} Tf {:.3} {:.3} {:.3} rg 1 0 0 1 {x:.2} {y:.2} Tm (",
        rgb.0, rgb.1, rgb.2
    );
    push_pdf_escaped(ops, text);
    ops.push_str(") Tj ET\n");
}

fn pdf_fill_rect(ops: &mut String, x: f32, y: f32, w: f32, h: f32, rgb: (f32, f32, f32)) {
    let _ = writeln!(
        ops,
        "{:.3} {:.3} {:.3} rg {x:.2} {y:.2} {w:.2} {h:.2} re f",
        rgb.0, rgb.1, rgb.2
    );
}

fn pdf_stroke_line(ops: &mut String, x1: f32, y1: f32, x2: f32, y2: f32, rgb: (f32, f32, f32)) {
    let _ = writeln!(
        ops,
        "{:.3} {:.3} {:.3} RG 0.6 w {x1:.2} {y1:.2} m {x2:.2} {y2:.2} l S",
        rgb.0, rgb.1, rgb.2
    );
}

pub fn render_pdf(bundle: &AuditExportBundle, scope: ExportScope) -> Vec<u8> {
    let items = build_report_lines(bundle, scope);
    let mut pages_ops: Vec<String> = Vec::new();
    let mut cur_ops = String::with_capacity(4096);

    pdf_fill_rect(&mut cur_ops, 0.0, 718.0, 612.0, 74.0, (0.059, 0.090, 0.165));
    pdf_fill_rect(&mut cur_ops, 0.0, 715.0, 612.0, 3.0, (0.310, 0.275, 0.898));
    pdf_draw_text(
        &mut cur_ops,
        "F2",
        14.0,
        42.0,
        760.0,
        (1.0, 1.0, 1.0),
        &bundle.title,
    );
    pdf_draw_text(
        &mut cur_ops,
        "F1",
        9.0,
        42.0,
        742.0,
        (0.647, 0.706, 0.988),
        &format!(
            "Generated: {}   |   Scope: {}   |   Collective Meko Memory & Postgres Audit",
            bundle.generated_at,
            bundle.scope.to_uppercase()
        ),
    );

    let mut y: f32 = 692.0;
    let mut row_parity: usize = 0;

    let start_new_page = |pages: &mut Vec<String>, ops: &mut String, cur_y: &mut f32| {
        pages.push(std::mem::take(ops));
        pdf_draw_text(
            ops,
            "F2",
            8.5,
            42.0,
            760.0,
            (0.278, 0.333, 0.412),
            &format!("{} (Continued)", bundle.title),
        );
        pdf_stroke_line(ops, 42.0, 752.0, 570.0, 752.0, (0.796, 0.835, 0.882));
        *cur_y = 732.0;
    };

    for item in items {
        let needed_h = match item {
            ReportLine::Section(_) => 44.0,
            ReportLine::SubHeading(_) => 26.0,
            ReportLine::Highlight(_) => 22.0,
            ReportLine::TableHeader(_) => 24.0,
            ReportLine::TableRow(_) => 14.0,
            ReportLine::Body(_) => 13.0,
            ReportLine::Divider => 10.0,
            ReportLine::Blank => 8.0,
        };
        if y - needed_h < 48.0 {
            start_new_page(&mut pages_ops, &mut cur_ops, &mut y);
        }

        match item {
            ReportLine::Section(s) => {
                pdf_fill_rect(&mut cur_ops, 42.0, y - 5.0, 528.0, 19.0, (0.933, 0.949, 1.0));
                pdf_fill_rect(&mut cur_ops, 42.0, y - 5.0, 3.0, 19.0, (0.310, 0.275, 0.898));
                pdf_draw_text(&mut cur_ops, "F2", 10.0, 52.0, y + 1.0, (0.118, 0.106, 0.294), &s);
                y -= 24.0;
                row_parity = 0;
            }
            ReportLine::Highlight(s) => {
                pdf_fill_rect(&mut cur_ops, 42.0, y - 4.0, 528.0, 16.0, (0.925, 0.992, 0.961));
                pdf_draw_text(&mut cur_ops, "F2", 8.8, 50.0, y + 1.0, (0.024, 0.373, 0.275), &s);
                y -= 20.0;
            }
            ReportLine::SubHeading(s) => {
                for line in wrap_text(&s, 88) {
                    if y < 52.0 {
                        start_new_page(&mut pages_ops, &mut cur_ops, &mut y);
                    }
                    pdf_draw_text(&mut cur_ops, "F2", 8.6, 42.0, y, (0.118, 0.161, 0.231), &line);
                    y -= 13.0;
                }
            }
            ReportLine::TableHeader(s) => {
                pdf_fill_rect(&mut cur_ops, 42.0, y - 3.5, 528.0, 14.0, (0.945, 0.961, 0.976));
                pdf_draw_text(&mut cur_ops, "F3", 7.6, 46.0, y + 0.5, (0.059, 0.090, 0.165), &s);
                pdf_stroke_line(&mut cur_ops, 42.0, y - 4.0, 570.0, y - 4.0, (0.796, 0.835, 0.882));
                y -= 15.0;
                row_parity = 0;
            }
            ReportLine::TableRow(s) => {
                if row_parity % 2 == 1 {
                    pdf_fill_rect(&mut cur_ops, 42.0, y - 3.0, 528.0, 12.0, (0.973, 0.980, 0.988));
                }
                row_parity += 1;
                pdf_draw_text(&mut cur_ops, "F3", 7.4, 46.0, y, (0.118, 0.161, 0.231), &s);
                y -= 12.0;
            }
            ReportLine::Body(s) => {
                for line in wrap_text(&s, 96) {
                    if y < 52.0 {
                        start_new_page(&mut pages_ops, &mut cur_ops, &mut y);
                    }
                    pdf_draw_text(&mut cur_ops, "F1", 8.5, 42.0, y, (0.200, 0.255, 0.333), &line);
                    y -= 12.0;
                }
            }
            ReportLine::Divider => {
                pdf_stroke_line(&mut cur_ops, 42.0, y + 3.0, 570.0, y + 3.0, (0.886, 0.910, 0.941));
                y -= 8.0;
            }
            ReportLine::Blank => {
                y -= 8.0;
            }
        }
    }
    pages_ops.push(cur_ops);

    let total_pages = pages_ops.len();
    for (idx, ops) in pages_ops.iter_mut().enumerate() {
        pdf_stroke_line(ops, 42.0, 38.0, 570.0, 38.0, (0.886, 0.910, 0.941));
        pdf_draw_text(
            ops,
            "F1",
            7.8,
            42.0,
            26.0,
            (0.392, 0.455, 0.545),
            &format!("AEGIS-MEKO Autonomous Fraud Defense  |  {}", bundle.generated_at),
        );
        pdf_draw_text(
            ops,
            "F2",
            7.8,
            516.0,
            26.0,
            (0.392, 0.455, 0.545),
            &format!("Page {} of {}", idx + 1, total_pages),
        );
    }

    let total_objs = 5 + total_pages * 2;
    let mut offsets = vec![0usize; total_objs + 1];
    let mut pdf = Vec::with_capacity(16384);
    pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

    let push_obj = |buf: &mut Vec<u8>, offs: &mut [usize], id: usize, body: &[u8]| {
        offs[id] = buf.len();
        buf.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        buf.extend_from_slice(body);
        if !body.ends_with(b"\n") {
            buf.push(b'\n');
        }
        buf.extend_from_slice(b"endobj\n");
    };

    let kids: String = (0..total_pages)
        .map(|i| format!("{} 0 R", 7 + i * 2))
        .collect::<Vec<_>>()
        .join(" ");

    push_obj(
        &mut pdf,
        &mut offsets,
        1,
        b"<< /Type /Catalog /Pages 2 0 R >>",
    );
    push_obj(
        &mut pdf,
        &mut offsets,
        2,
        format!("<< /Type /Pages /Kids [{kids}] /Count {total_pages} >>").as_bytes(),
    );
    push_obj(
        &mut pdf,
        &mut offsets,
        3,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    );
    push_obj(
        &mut pdf,
        &mut offsets,
        4,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
    );
    push_obj(
        &mut pdf,
        &mut offsets,
        5,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
    );

    for (i, ops) in pages_ops.iter().enumerate() {
        let content_id = 6 + i * 2;
        let page_id = 7 + i * 2;
        let stream_bytes = ops.as_bytes();
        let mut content_body =
            format!("<< /Length {} >>\nstream\n", stream_bytes.len()).into_bytes();
        content_body.extend_from_slice(stream_bytes);
        content_body.extend_from_slice(b"endstream");
        push_obj(&mut pdf, &mut offsets, content_id, &content_body);

        let page_dict = format!(
            "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /MediaBox [0 0 612 792] /Contents {content_id} 0 R >>"
        );
        push_obj(&mut pdf, &mut offsets, page_id, page_dict.as_bytes());
    }

    let xref_offset = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n", total_objs + 1).as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for off in &offsets[1..] {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!("trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n", total_objs + 1)
            .as_bytes(),
    );
    pdf
}

pub fn render_export(bundle: &AuditExportBundle, format: ExportFormat, scope: ExportScope) -> Vec<u8> {
    match format {
        ExportFormat::Csv => render_csv(bundle, scope).into_bytes(),
        ExportFormat::Json => serde_json::to_string_pretty(bundle)
            .unwrap_or_else(|_| "{}".to_string())
            .into_bytes(),
        ExportFormat::Xml => render_xml(bundle).into_bytes(),
        ExportFormat::Txt => render_txt(bundle, scope).into_bytes(),
        ExportFormat::Pdf => render_pdf(bundle, scope),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use serde_json::json;

    fn sample_bundle() -> AuditExportBundle {
        AuditExportBundle {
            title: "Web3 ATO Report & Audit <Test>".to_string(),
            generated_at: "2026-12-27T00:00:00Z".to_string(),
            scope: "full".to_string(),
            summary: Some(ExportSummary {
                with_meko: None,
                without_meko: None,
                total_saved_usd: 194420.72,
            }),
            cases: Some(vec![AttackCaseComparison {
                attack_case_id: "ATO-RING-01".to_string(),
                scenario_tag: "ato_fraud_ring".to_string(),
                victim_user_id: "usr_059".to_string(),
                victim_handle: "trader_059.eth".to_string(),
                total_steps: 4,
                at_risk_usd: 15000.0,
                without_meko_decision: "ALLOW".to_string(),
                without_meko_step: None,
                with_meko_decision: "BLOCK".to_string(),
                with_meko_step: Some(2),
                steps_earlier_with_meko: 2,
                saved_usd: 15000.0,
            }]),
            decisions: Some(vec![AgentDecision {
                decision_id: "dec_test01".to_string(),
                run_id: "run_with_meko_1".to_string(),
                mode: "with_meko".to_string(),
                event_id: "evt_0001".to_string(),
                seq_no: 42,
                user_id: "usr_059".to_string(),
                channel: "login".to_string(),
                agent_name: "login_agent".to_string(),
                decision: "BLOCK".to_string(),
                risk_score: 100,
                reason: "=HYPERLINK(\"bad\") | Risk <High> & \"Quoted\", comma\nnewline\u{0007}".to_string(),
                signal_saved: true,
                meko_conversation_id: Some("conv_1".to_string()),
                meko_message_id: Some("msg_1".to_string()),
                meko_memory_ids: json!([]),
                meko_retrievals: json!([]),
                postgres_context: json!({}),
                steps_before_takeover: Some(2),
                latency_ms: 45,
                tokens_used: 180,
                created_at: Utc::now(),
            }]),
        }
    }

    #[test]
    fn csv_escapes_quotes_commas_newlines_and_formula_prefixes() {
        let b = sample_bundle();
        let csv_full = String::from_utf8(render_export(&b, ExportFormat::Csv, ExportScope::Full)).unwrap();
        assert!(csv_full.contains("SUMMARY") || csv_full.contains("CASE,ATO-RING-01"));
        assert!(csv_full.contains("\"'=HYPERLINK"));
        assert!(!csv_full.contains('\n' ) || csv_full.lines().count() == 3); // header + CASE + DECISION (embedded newline stripped)

        let csv_cases = String::from_utf8(render_export(&b, ExportFormat::Csv, ExportScope::Cases)).unwrap();
        assert!(csv_cases.starts_with("attack_case_id,scenario_tag,"));
        assert!(csv_cases.contains("ATO-RING-01,ato_fraud_ring"));

        let mut cell = String::new();
        super::push_csv_cell(&mut cell, "\n=CMD('calc')", true);
        assert_eq!(cell, "\"' =CMD('calc')\"");
    }

    #[test]
    fn xml_escapes_entities_and_strips_illegal_control_chars() {
        let b = sample_bundle();
        let xml = String::from_utf8(render_export(&b, ExportFormat::Xml, ExportScope::Full)).unwrap();
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(xml.contains("&lt;Test&gt;"));
        assert!(xml.contains("&lt;High&gt; &amp; &quot;Quoted&quot;"));
        assert!(!xml.contains('\u{0007}'));
        assert!(xml.ends_with("</aegis_meko_export>\n"));
    }

    #[test]
    fn json_export_is_valid_json() {
        let b = sample_bundle();
        let js = String::from_utf8(render_export(&b, ExportFormat::Json, ExportScope::Full)).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&js).expect("valid JSON");
        assert_eq!(parsed["cases"][0]["attack_case_id"], "ATO-RING-01");
        assert_eq!(parsed["decisions"][0]["decision_id"], "dec_test01");
    }

    #[test]
    fn txt_export_renders_structured_report() {
        let b = sample_bundle();
        let txt = String::from_utf8(render_export(&b, ExportFormat::Txt, ExportScope::Full)).unwrap();
        assert!(txt.contains("EXECUTIVE BENCHMARK SUMMARY"));
        assert!(txt.contains("ATO-RING-01"));
        assert!(txt.contains("dec_test01"));
        assert!(txt.contains("END OF AEGIS-MEKO AUDIT REPORT"));
        assert!(!txt.contains('\u{0007}'));
    }

    #[test]
    fn pdf_export_generates_valid_binary_pdf_with_exact_xref() {
        let b = sample_bundle();
        let pdf = render_export(&b, ExportFormat::Pdf, ExportScope::Full);
        let text = String::from_utf8_lossy(&pdf);
        assert!(pdf.starts_with(b"%PDF-1.4\n"));
        assert!(text.contains("/Type /Catalog"));
        assert!(text.contains("/BaseFont /Helvetica-Bold"));
        assert!(text.contains("Page 1 of 1"));
        assert!(text.ends_with("%%EOF\n"));

        // Verify startxref points directly to "xref\n"
        let marker = "startxref\n";
        let pos = text.rfind(marker).expect("startxref present");
        let after = &text[pos + marker.len()..];
        let xref_off: usize = after.lines().next().unwrap().trim().parse().unwrap();
        assert!(pdf[xref_off..].starts_with(b"xref\n"));
    }
}
