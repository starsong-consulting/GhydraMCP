"""Table-based output formatter using rich library."""

import io
import os
import sys
from typing import Any, Dict

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from .base import BaseFormatter


def varnode_text(node: Any) -> str:
    """Render a P-code varnode as a short human-readable string.

    The plugin answers {"size": 4, "register": "RAX", "name": "local_8"} or
    {"size": 4, "constant": 1} for a varnode.

    Args:
        node: The varnode object (or None)

    Returns:
        A short description, empty when there is nothing to show
    """
    if node is None:
        return ""
    if not isinstance(node, dict):
        return str(node)

    if "constant" in node:
        try:
            text = f"#{int(node['constant']):#x}"
        except (TypeError, ValueError):
            text = f"#{node['constant']}"
    else:
        text = ""
        for key in ("register", "address", "unique"):
            value = node.get(key)
            if value is not None:
                text = str(value)
                break

    name = node.get("name")
    if name:
        text = f"{text}({name})" if text else str(name)
    return text


class TableFormatter(BaseFormatter):
    """Formatter that outputs rich terminal tables and formatted text.

    Uses the rich library to create attractive terminal output with
    tables, syntax highlighting, and colors.
    """

    def __init__(self, use_colors: bool = True):
        """Initialize table formatter.

        Args:
            use_colors: Enable colored output
        """
        # Only colorize when stdout is a real terminal. The old force_terminal=use_colors
        # leaked ANSI codes into piped output, corrupting programmatic/agent parsing of hex
        # addresses. Auto-detect the TTY so default output is agent-clean without --no-color,
        # and honor the NO_COLOR convention (https://no-color.org).
        self._use_colors = use_colors and not os.environ.get("NO_COLOR") and sys.stdout.isatty()
        self.console = Console(
            color_system="auto" if self._use_colors else None,
            force_terminal=self._use_colors or None,
        )

    def _capture(self, renderable) -> str:
        """Capture rich renderable output to string.

        Args:
            renderable: Rich renderable object

        Returns:
            Captured string output
        """
        buffer = io.StringIO()
        # Mirror the main console's color decision (TTY-aware) so captured output is
        # plain when stdout is piped.
        temp_console = Console(
            file=buffer,
            color_system="auto" if self._use_colors else None,
            force_terminal=self._use_colors or None,
        )
        temp_console.print(renderable, soft_wrap=True)
        return buffer.getvalue().rstrip()

    def _row(self, table: Table, *values) -> None:
        """Add a row whose cells are NOT interpreted as Rich markup.

        Cell values come from Ghidra: a string like "[error] cannot open" was parsed as a
        style tag and silently lost. Wrapping in Text keeps the value verbatim while the
        markup this formatter writes itself (titles, headers) still renders.
        """
        table.add_row(*[Text(str(value)) for value in values])

    def format_functions_list(self, data: Dict[str, Any]) -> str:
        """Format function list as table."""
        result = data.get("result", [])

        # Get total count from metadata
        # Pagination lands under "meta" with keys offset/limit/total (Response.pagination).
        # "metadata"/"size" never existed, so the title reported the PAGE SIZE as the total
        # and a truncated list looked complete.
        meta = data.get("meta", {}) or {}
        total = meta.get("total", len(result))
        offset = meta.get("offset", 0)

        if not result:
            return self._capture("[yellow]No functions found[/yellow] (0 total)")

        table = Table(title=f"Functions ({total} total)", show_lines=False)
        table.add_column("Address", style="cyan", no_wrap=True)
        table.add_column("Name", style="green")
        table.add_column("Signature", style="yellow", overflow="fold")

        for fn in result:
            self._row(table,
                fn.get("address", "?"),
                fn.get("name", "?"),
                fn.get("signature", "")[:100]
            )

        # Add pagination info if showing subset
        if total > len(result):
            table.caption = f"Showing {offset + 1}-{offset + len(result)} of {total}"

        return self._capture(table)

    def format_function_info(self, data: Dict[str, Any]) -> str:
        """Format single function info."""
        result = data.get("result", {})

        if not result:
            return self._capture("[yellow]No function info available[/yellow]")

        lines = [
            f"[cyan]Address:[/cyan] {escape(str(result.get('address', '?')))}",
            f"[cyan]Name:[/cyan] {escape(str(result.get('name', '?')))}",
            f"[cyan]Signature:[/cyan] {escape(str(result.get('signature', '?')))}",
        ]

        if result.get("entryPoint"):
            lines.append(f"[cyan]Entry Point:[/cyan] {escape(str(result['entryPoint']))}")

        if result.get("thunk"):
            lines.append(f"[cyan]Thunk:[/cyan] {escape(str(result['thunk']))}")

        panel = Panel("\n".join(lines), title="Function Info", border_style="blue")
        return self._capture(panel)

    def format_function_variables(self, data: Dict[str, Any]) -> str:
        """Format a function's variables (parameters and locals) as a table.

        The endpoint answers {function: {name, address}, variables: [...]}; the generic
        function-info formatter printed "?" for every field and dropped the variables.
        """
        result = data.get("result", {})
        if not isinstance(result, dict):
            result = {}

        fn = result.get("function", {}) or {}
        variables = result.get("variables", []) or []

        header = (
            f"[cyan]{escape(str(fn.get('name', '?')))}[/cyan] "
            f"@ {escape(str(fn.get('address', '?')))}"
        )

        if not variables:
            return self._capture(f"{header}\n[yellow]No variables found[/yellow]")

        table = Table(title=f"Variables ({len(variables)})", show_lines=False)
        table.add_column("Name", style="green")
        table.add_column("Type", style="yellow")
        table.add_column("Kind", style="cyan")
        table.add_column("Storage", style="dim")
        table.add_column("Source", style="dim")

        for var in variables:
            if not isinstance(var, dict):
                continue
            self._row(table,
                var.get("name", "?"),
                var.get("type", "?"),
                "parameter" if var.get("isParameter") else "local",
                var.get("storage", ""),
                var.get("source", ""),
            )

        return self._capture(header) + "\n" + self._capture(table)

    def format_decompiled_code(self, data: Dict[str, Any]) -> str:
        """Format decompiled code with syntax highlighting."""
        result = data.get("result", {})
        code = (result.get("decompiled") or result.get("decompilation")
                or result.get("ccode") or result.get("decompiled_text", ""))
        retry_recommended = bool(result.get("retry_recommended"))
        suggested_timeout = result.get("suggested_timeout_seconds")
        message = result.get("message")
        # The plugin reports a failed decompilation as success=false plus errorMessage. Only
        # the bridge-only keys were read before, so a timeout or decompiler failure was
        # rendered as "No decompiled code available" and the command still exited 0.
        decompile_error = result.get("decompile_error") or result.get("errorMessage")
        failed = result.get("success") is False

        advisory_lines = []
        if retry_recommended:
            if message:
                advisory_lines.append(f"// {message}")
            if suggested_timeout:
                advisory_lines.append(f"// Suggested timeout: {suggested_timeout}s")
            if decompile_error:
                advisory_lines.append(f"// Decompiler error: {decompile_error}")

        if advisory_lines:
            advisory_text = "\n".join(advisory_lines)
            if code:
                if advisory_text.lower() not in code.lower():
                    code = f"{code.rstrip()}\n\n{advisory_text}"
            else:
                code = advisory_text

        if not code:
            if failed or decompile_error:
                reason = decompile_error or "decompilation did not complete"
                return self._capture(f"[red]Decompilation failed:[/red] {escape(str(reason))}")
            return self._capture("[red]No decompiled code available[/red]")

        code = code.strip()

        syntax = Syntax(
            code,
            "c",
            theme="monokai",
            line_numbers=True,
            word_wrap=False
        )

        rendered = self._capture(syntax)
        extras = self._format_decompile_extras(result)
        if extras:
            return rendered + "\n" + extras
        return rendered

    def _format_decompile_extras(self, result: Dict[str, Any]) -> str:
        """Render the optional extras of a decompilation.

        The plugin only fills style, syntaxTree and addressMap in when the request
        asked for them, so an ordinary decompilation renders exactly as before.

        Args:
            result: The "result" object of the decompilation response

        Returns:
            Formatted string output (empty when there is nothing extra)
        """
        if not isinstance(result, dict):
            return ""

        parts = []

        style = result.get("style")
        if style:
            parts.append(self._capture(f"[cyan]Decompiler style:[/cyan] {escape(str(style))}"))

        address_map = result.get("addressMap")
        if isinstance(address_map, list) and address_map:
            table = Table(title="Address Map", show_lines=False)
            table.add_column("Line", style="cyan", justify="right")
            table.add_column("Address", style="green", no_wrap=True)
            for entry in address_map:
                if not isinstance(entry, dict):
                    continue
                self._row(table, str(entry.get("line", "?")), entry.get("address", "?"))
            parts.append(self._capture(table))

        syntax_tree = result.get("syntaxTree")
        if isinstance(syntax_tree, list) and syntax_tree:
            tree = Tree("[cyan]Syntax Tree[/cyan]")
            for node in syntax_tree:
                tree.add(self._syntax_node(node))
            parts.append(self._capture(tree))

        return "\n".join(parts)

    def _syntax_node(self, node: Any) -> Tree:
        """Build one node of the decompiler token tree."""
        if not isinstance(node, dict):
            return Tree(Text(str(node)))

        parts = []
        node_type = node.get("type")
        if node_type:
            parts.append(str(node_type))
        text = node.get("text")
        if text:
            parts.append(str(text))
        address = node.get("address")
        if address:
            parts.append(f"@{address}")
        pcode = node.get("pcode")
        if pcode:
            parts.append(f"pcode={pcode}")
        variable = node.get("variable")
        if variable:
            parts.append(f"var={variable}")

        branch = Tree(Text(" ".join(parts)))
        children = node.get("children")
        if isinstance(children, list):
            for child in children:
                branch.add(self._syntax_node(child))
        return branch

    def format_disassembly(self, data: Dict[str, Any]) -> str:
        """Format disassembly listing."""
        result = data.get("result", {})
        meta = data.get("meta", {}) or {}

        # The function endpoints paginate the instruction list directly into `result`
        # (PaginatedResult.toResponse) and carry the function summary under meta.function;
        # older payloads nested the list under result.instructions. Accepting only the
        # nested shape crashed with AttributeError on every current response.
        if isinstance(result, list):
            instructions = result
            func_info = meta.get("function", {}) if isinstance(meta, dict) else {}
            total = meta.get("total", len(instructions)) if isinstance(meta, dict) else len(instructions)
        elif isinstance(result, dict):
            instructions = result.get("instructions", [])
            func_info = result.get("function", {})
            total = result.get("totalInstructions", len(instructions))
        else:
            instructions, func_info, total = [], {}, 0

        offset = meta.get("offset", 0) if isinstance(meta, dict) else 0
        # The server publishes the REAL number of instructions in meta.total and flags a
        # capped count with meta.truncated. Reporting the page size as the total made a
        # truncated listing look complete.
        truncated = bool(meta.get("truncated")) if isinstance(meta, dict) else False

        if not instructions:
            return self._capture("[red]No disassembly available[/red]")

        title = func_info.get("name", "Disassembly") if isinstance(func_info, dict) else "Disassembly"

        lines = []
        for instr in instructions:
            if not isinstance(instr, dict):
                continue
            addr = instr.get("address", "?")
            bytez = instr.get("bytes", "")
            mnemonic = instr.get("mnemonic", "?")
            operands = instr.get("operands", "")
            lines.append(f"{addr}  {bytez:<20s} {mnemonic:<8s} {operands}")

        disasm_text = "\n".join(lines)

        header = f"[cyan]{escape(str(title))}[/cyan] ({total} instructions)\n"
        if total > len(instructions):
            header += f"[dim]Showing {offset + 1}-{offset + len(instructions)} of {total}[/dim]\n"
        output = self._capture(header) + "\n" + disasm_text
        if truncated:
            output += "\n" + self._capture(
                "[yellow]Result truncated: the server stopped counting at its hard cap, "
                "so the total is a lower bound.[/yellow]")
        return output

    def format_memory(self, data: Dict[str, Any]) -> str:
        """Format memory as hex dump."""
        result = data.get("result", {})
        addr = result.get("address", "???")
        # Javalin server sends "hex" (continuous string); older builds sent
        # "hexBytes" (space-separated pairs). Every non-hex format (base64, string) comes
        # back as a byte array under "bytes", which used to render as "No memory data
        # available" even though the server had returned the bytes.
        hex_bytes = result.get("hex") or result.get("hexBytes") or ""
        if not hex_bytes:
            raw = result.get("bytes")
            if isinstance(raw, list) and raw:
                try:
                    hex_bytes = "".join(f"{int(b) & 0xFF:02x}" for b in raw)
                except (TypeError, ValueError):
                    hex_bytes = ""

        if not hex_bytes:
            return self._capture("[red]No memory data available[/red]")

        # The server already returns the address with its "0x" prefix; prefixing again
        # printed "Memory at 0x0x401000".
        shown_addr = str(addr)
        if not shown_addr.lower().startswith("0x"):
            shown_addr = f"0x{shown_addr}"
        lines = [f"[cyan]Memory at {escape(shown_addr)}:[/cyan]\n"]

        if " " in hex_bytes.strip():
            byte_pairs = hex_bytes.split()
        else:
            cleaned = hex_bytes.strip()
            byte_pairs = [cleaned[i:i+2] for i in range(0, len(cleaned), 2)]

        for i in range(0, len(byte_pairs), 16):
            chunk = byte_pairs[i:i+16]

            # Address offset
            offset = f"{i:08x}"

            # Hex part - format each byte with fixed width
            hex_part = " ".join(f"{bp:>2}" for bp in chunk)

            # ASCII part
            ascii_part = ""
            for bp in chunk:
                try:
                    b = int(bp, 16)
                    ascii_part += chr(b) if 32 <= b < 127 else "."
                except:
                    ascii_part += "?"

            # The ASCII column can contain '[' and ']' (memory bytes), which Rich would eat
            # as a style tag.
            lines.append(f"[dim]{offset}[/dim]  {hex_part:<48}  [dim]{escape(ascii_part)}[/dim]")

        return self._capture("\n".join(lines))

    def format_xrefs(self, data: Dict[str, Any]) -> str:
        """Format cross-references as table."""
        result = data.get("result", {})
        references = result.get("references", []) if isinstance(result, dict) else result
        if not isinstance(references, list):
            references = []

        meta = data.get("meta", {}) or {}
        if not isinstance(meta, dict):
            meta = {}
        # meta.total is the real number of matches; meta.truncated flags a capped count.
        total = meta.get("total", len(references))
        offset = meta.get("offset", 0)
        truncated = bool(meta.get("truncated"))

        if not references:
            return self._capture("[yellow]No cross-references found[/yellow]")

        table = Table(title=f"Cross-References ({total} total)", show_lines=False)
        table.add_column("From", style="cyan", no_wrap=True)
        table.add_column("To", style="green", no_wrap=True)
        table.add_column("Type", style="yellow")
        table.add_column("From Function", style="dim")

        for xref in references:
            # XrefDto uses fromAddress/toAddress/fromFunction; accept legacy names.
            from_func = xref.get("fromFunction") or ""
            if not from_func and isinstance(xref.get("from_function"), dict):
                from_func = xref["from_function"].get("name", "")
            self._row(table,
                xref.get("fromAddress") or xref.get("from_addr", "?"),
                xref.get("toAddress") or xref.get("to_addr", "?"),
                xref.get("refType", "?"),
                from_func
            )

        if total > len(references):
            table.caption = f"Showing {offset + 1}-{offset + len(references)} of {total}"

        output = self._capture(table)
        if truncated:
            output += "\n" + self._capture(
                "[yellow]Result truncated: the server stopped counting at its hard cap, "
                "so the total is a lower bound.[/yellow]")
        return output

    def format_scalars(self, data: Dict[str, Any]) -> str:
        """Format scalar search results as table."""
        results = data.get("result", [])
        meta = data.get("meta", {}) or {}

        if not results:
            if meta.get("scanTruncated"):
                return self._capture("[yellow]No scalars found[/yellow] (scan truncated; "
                                     "narrow with --in-function or a more specific value)")
            return self._capture("[yellow]No scalars found[/yellow]")

        offset = meta.get("offset", 0)
        table = Table(title=f"Scalars ({offset + 1}-{offset + len(results)})", show_lines=False)
        table.add_column("Address", style="cyan", no_wrap=True)
        table.add_column("Value", style="green", no_wrap=True)
        table.add_column("Op", style="dim", no_wrap=True)
        table.add_column("Instruction", style="yellow", overflow="fold")
        table.add_column("In Function", style="white")
        table.add_column("Calls", style="magenta")

        for s in results:
            self._row(table,
                s.get("address", "?"),
                s.get("hexValue", str(s.get("value", "?"))),
                str(s.get("operandIndex", "")),
                s.get("instruction", ""),
                s.get("inFunction") or "-",
                s.get("toFunction") or "",
            )

        output = self._capture(table)
        if meta.get("scanTruncated"):
            output += "\n" + self._capture("[yellow]Scan truncated to keep the UI responsive; "
                                           "results may be incomplete - narrow with --in-function "
                                           "or a more specific value.[/yellow]")
        return output

    def format_data_list(self, data: Dict[str, Any]) -> str:
        """Format data items list as table."""
        result = data.get("result", [])

        if not result:
            return self._capture("[yellow]No data items found[/yellow]")

        table = Table(title=f"Data Items ({len(result)} items)", show_lines=False)
        table.add_column("Address", style="cyan", no_wrap=True)
        table.add_column("Name", style="green")
        table.add_column("Type", style="yellow")
        table.add_column("Value", style="white", overflow="fold")

        for item in result:
            value = item.get("value", "")
            if isinstance(value, str) and len(value) > 50:
                value = value[:47] + "..."

            self._row(table,
                item.get("address", "?"),
                item.get("label") or item.get("name", ""),  # DataDto field is 'label'
                item.get("dataType", "?"),
                str(value)
            )

        return self._capture(table)

    def format_strings_list(self, data: Dict[str, Any]) -> str:
        """Format strings list as table."""
        result = data.get("result", [])

        if not result:
            return self._capture("[yellow]No strings found[/yellow]")

        table = Table(title=f"Strings ({len(result)} items)", show_lines=False)
        table.add_column("Address", style="cyan", no_wrap=True)
        table.add_column("Value", style="green", overflow="fold")

        for string in result:
            value = string.get("value", "")
            if len(value) > 80:
                value = value[:77] + "..."

            self._row(table,
                string.get("address", "?"),
                value
            )

        return self._capture(table)

    def format_structs_list(self, data: Dict[str, Any]) -> str:
        """Format structs list as table."""
        result = data.get("result", [])

        if not result:
            return self._capture("[yellow]No structs found[/yellow]")

        table = Table(title=f"Structs ({len(result)} items)", show_lines=False)
        table.add_column("Name", style="cyan")
        table.add_column("Size", style="yellow", justify="right")
        table.add_column("Fields", style="green", justify="right")

        for struct in result:
            self._row(table,
                struct.get("name", "?"),
                str(struct.get("size", 0)),
                str(struct.get("numFields", struct.get("fieldCount", 0)))
            )

        return self._capture(table)

    def format_struct_info(self, data: Dict[str, Any]) -> str:
        """Format struct info with fields as tree."""
        result = data.get("result", {})

        if not result:
            return self._capture("[yellow]No struct info available[/yellow]")

        tree = Tree(f"[cyan]{escape(str(result.get('name', '?')))}[/cyan] (size: {result.get('size', 0)})")

        fields = result.get("fields", [])
        for field in fields:
            field_str = (
                f"[green]{escape(str(field.get('name', '?')))}[/green] "
                f"[yellow]{escape(str(field.get('type', '?')))}[/yellow] "
                f"@ offset {field.get('offset', 0)}"
            )
            tree.add(field_str)

        return self._capture(tree)

    def format_project_info(self, data: Dict[str, Any]) -> str:
        """Format project info as panel."""
        result = data.get("result", {})

        if not result:
            return self._capture("[yellow]No project info available[/yellow]")

        lines = [
            f"[cyan]Name:[/cyan] {escape(str(result.get('name', '?')))}",
            f"[cyan]Location:[/cyan] {escape(str(result.get('location', '?')))}",
        ]

        if result.get("fileCount") is not None:
            lines.append(f"[cyan]File Count:[/cyan] {escape(str(result['fileCount']))}")

        panel = Panel("\n".join(lines), title="Project Info", border_style="blue")
        return self._capture(panel)

    def format_instances_list(self, data: Dict[str, Any]) -> str:
        """Format instances list as table."""
        instances = data.get("instances", [])

        if not instances:
            return self._capture("[yellow]No Ghidra instances found[/yellow]")

        table = Table(title=f"Ghidra Instances ({len(instances)} found)", show_lines=False)
        table.add_column("Port", style="cyan", justify="right")
        table.add_column("URL", style="blue")
        table.add_column("Project", style="green")
        table.add_column("File", style="yellow")

        for inst in instances:
            self._row(table,
                str(inst.get("port", "?")),
                inst.get("url", "?"),
                inst.get("project", "-"),
                inst.get("file", "-")
            )

        return self._capture(table)

    def format_simple_result(self, data: Dict[str, Any]) -> str:
        """Format simple success/info response."""
        result = data.get("result", {})

        if isinstance(result, str):
            return self._capture(f"[green]{escape(result)}[/green]")

        if isinstance(result, dict) and "message" in result:
            return self._capture(f"[green]{escape(str(result['message']))}[/green]")

        if isinstance(result, list):
            if not result:
                return self._capture("[green]Success[/green] (no items)")
            rows = []
            for item in result:
                if isinstance(item, dict):
                    rows.append(", ".join(
                        f"{escape(str(k))}: {escape(str(v))}" for k, v in item.items() if k != "_links"
                    ))
                else:
                    rows.append(escape(str(item)))
            return self._capture("\n".join(rows))

        lines = []
        for key, value in result.items():
            if key not in ("_links",):
                lines.append(f"[cyan]{escape(str(key))}:[/cyan] {escape(str(value))}")

        if lines:
            return self._capture("\n".join(lines))

        return self._capture("[green]Success[/green]")

    def format_classes_list(self, data: Dict[str, Any]) -> str:
        """Format classes list as table."""
        result = data.get("result", [])

        if not result:
            return self._capture("[yellow]No classes found[/yellow]")

        table = Table(title=f"Classes ({len(result)} items)", show_lines=False)
        table.add_column("Name", style="cyan")
        table.add_column("Namespace", style="dim")

        for item in result:
            self._row(table,
                item.get("simpleName", item.get("name", "?")),
                item.get("namespace", "")
            )

        return self._capture(table)

    def format_symbols_list(self, data: Dict[str, Any]) -> str:
        """Format symbols list as table."""
        result = data.get("result", [])

        if not result:
            return self._capture("[yellow]No symbols found[/yellow]")

        table = Table(title=f"Symbols ({len(result)} items)", show_lines=False)
        table.add_column("Address", style="cyan", no_wrap=True)
        table.add_column("Type", style="yellow")
        table.add_column("Name", style="green")

        for item in result:
            primary = " *" if item.get("isPrimary") else ""
            self._row(table,
                item.get("address", "?"),
                item.get("type", "?"),
                item.get("name", "?") + primary
            )

        return self._capture(table)

    def format_segments_list(self, data: Dict[str, Any]) -> str:
        """Format segments list as table."""
        result = data.get("result", [])

        if not result:
            return self._capture("[yellow]No segments found[/yellow]")

        table = Table(title=f"Segments ({len(result)} items)", show_lines=False)
        table.add_column("Name", style="cyan")
        table.add_column("Start", style="green", no_wrap=True)
        table.add_column("End", style="green", no_wrap=True)
        table.add_column("Size", style="yellow", justify="right")
        table.add_column("Perms", style="white")
        table.add_column("Init", style="dim")

        for seg in result:
            # MemoryBlockDto serializes isRead/isWrite/isExecute/isInitialized.
            perms = ""
            perms += "R" if seg.get("isRead", seg.get("readable")) else "-"
            perms += "W" if seg.get("isWrite", seg.get("writable")) else "-"
            perms += "X" if seg.get("isExecute", seg.get("executable")) else "-"
            init = "init" if seg.get("isInitialized", seg.get("initialized")) else "uninit"
            self._row(table,
                seg.get("name", "?"),
                seg.get("start", "?"),
                seg.get("end", "?"),
                str(seg.get("size", 0)),
                perms,
                init
            )

        return self._capture(table)

    def format_namespaces_list(self, data: Dict[str, Any]) -> str:
        """Format namespaces list as table."""
        result = data.get("result", [])

        if not result:
            return self._capture("[yellow]No namespaces found[/yellow]")

        table = Table(title=f"Namespaces ({len(result)} items)", show_lines=False)
        table.add_column("Name", style="cyan")

        for item in result:
            name = item if isinstance(item, str) else item.get("name", "?")
            self._row(table,name)

        return self._capture(table)

    def format_variables_list(self, data: Dict[str, Any]) -> str:
        """Format variables list as table."""
        result = data.get("result", [])

        if not result:
            return self._capture("[yellow]No variables found[/yellow]")

        table = Table(title=f"Variables ({len(result)} items)", show_lines=False)
        table.add_column("Address", style="cyan", no_wrap=True)
        table.add_column("Scope", style="yellow")
        table.add_column("Type", style="green")
        table.add_column("Name", style="white")
        table.add_column("Function", style="dim")

        for v in result:
            self._row(table,
                v.get("address", "?"),
                v.get("type", "?"),
                v.get("dataType", "?"),
                v.get("name", "?"),
                v.get("function", "")
            )

        return self._capture(table)

    def format_datatypes_list(self, data: Dict[str, Any]) -> str:
        """Format datatypes list as table."""
        result = data.get("result", [])

        if not result:
            return self._capture("[yellow]No data types found[/yellow]")

        table = Table(title=f"Data Types ({len(result)} items)", show_lines=False)
        table.add_column("Kind", style="yellow")
        table.add_column("Name", style="cyan")
        table.add_column("Size", style="green", justify="right")
        table.add_column("Category", style="dim")

        for dt in result:
            self._row(table,
                dt.get("kind", "?"),
                dt.get("name", "?"),
                str(dt.get("length", 0)),
                dt.get("category", "/")
            )

        return self._capture(table)

    def format_callgraph(self, data: Dict[str, Any]) -> str:
        """Format analysis callgraph as a readable tree with summary.

        Server shape: {root: {name, address, ...}, depth, direction,
                       callers: [{function: {...}, callers: [...]}],
                       callees: [{function: {...}, callees: [...]}]}
        """
        result = data.get("result", {})
        if not isinstance(result, dict) or not isinstance(result.get("root"), dict):
            return self._capture("[yellow]No call graph data available[/yellow]")

        root = result["root"]
        root_name = root.get("name", "?")
        root_addr = root.get("address", "")
        depth = result.get("depth")

        summary = self._capture(
            f"[cyan]Call Graph[/cyan] for {escape(str(root_name))} ({escape(str(root_addr))})"
            + (f" depth={depth}" if depth is not None else "")
        )

        def build_tree(title: str, nodes, child_key: str) -> str:
            tree = Tree(f"[cyan]{title}[/cyan]")

            def add_nodes(parent, items, level=0, budget=None):
                if budget is None:
                    budget = [200]
                if not isinstance(items, list):
                    return
                for node in items:
                    if budget[0] <= 0:
                        parent.add("[dim]...[/dim]")
                        return
                    if not isinstance(node, dict):
                        continue
                    fn = node.get("function", {})
                    label = f"{fn.get('name', '?')} ({fn.get('address', '?')})"
                    child = parent.add(f"[green]{escape(str(label))}[/green]")
                    budget[0] -= 1
                    add_nodes(child, node.get(child_key), level + 1, budget)

            add_nodes(tree, nodes)
            return self._capture(tree)

        parts = [summary]
        callers = result.get("callers")
        if callers is not None:
            parts.append(build_tree(f"Callers ({len(callers)})", callers, "callers")
                         if callers else self._capture("[yellow]No callers[/yellow]"))
        callees = result.get("callees")
        if callees is not None:
            parts.append(build_tree(f"Callees ({len(callees)})", callees, "callees")
                         if callees else self._capture("[yellow]No callees[/yellow]"))

        return "\n".join(parts)

    def format_dataflow(self, data: Dict[str, Any]) -> str:
        """Format analysis dataflow output."""
        result = data.get("result", {})
        if not isinstance(result, dict):
            return self._capture("[yellow]No data flow data available[/yellow]")

        steps = result.get("steps", [])
        if not isinstance(steps, list):
            steps = []

        table = Table(title="Data Flow", show_lines=False)
        table.add_column("Step", style="cyan", justify="right")
        table.add_column("Address", style="green", no_wrap=True)
        table.add_column("Instruction", style="white", overflow="fold")
        table.add_column("Function", style="dim")
        table.add_column("Refs", style="yellow", justify="right")

        for i, step in enumerate(steps, start=1):
            if not isinstance(step, dict):
                continue
            # Server steps carry instruction text + containing function + references.
            self._row(table,
                str(i),
                str(step.get("address", step.get("to", step.get("from", "?")))),
                str(step.get("instruction", step.get("description", step.get("label", "")))),
                str(step.get("function", "")),
                str(step.get("reference_count", len(step.get("references", []))))
            )

        header = []
        for key in ("start_address", "address", "direction", "max_steps", "truncated"):
            if key in result:
                header.append(f"[cyan]{key}:[/cyan] {escape(str(result.get(key)))}")

        if not table.rows:
            return self._capture("\n".join(header) if header else "[yellow]No data flow steps found[/yellow]")

        header_text = self._capture("\n".join(header)) if header else ""
        body = self._capture(table)
        return f"{header_text}\n{body}".strip()

    def format_pcode(self, data: Dict[str, Any]) -> str:
        """Format the P-code operations of a function as a table."""
        result = data.get("result", {})
        if not isinstance(result, dict):
            return self._capture("[yellow]No P-code available[/yellow]")

        function = result.get("function", {}) or {}
        if not isinstance(function, dict):
            function = {}
        operations = result.get("operations", []) or []
        if not isinstance(operations, list):
            operations = []
        count = result.get("count", len(operations))

        header = (
            f"[cyan]{escape(str(function.get('name', '?')))}[/cyan] "
            f"@ {escape(str(function.get('address', '?')))}"
        )

        if not operations:
            return self._capture(header) + "\n" + self._capture("[yellow]No P-code operations[/yellow]")

        table = Table(title=f"P-Code ({count} operations)", show_lines=False)
        table.add_column("Address", style="cyan", no_wrap=True)
        table.add_column("Order", style="dim", justify="right")
        table.add_column("Op", style="green", no_wrap=True)
        table.add_column("Output", style="yellow")
        table.add_column("Inputs", style="white", overflow="fold")

        for op in operations:
            if not isinstance(op, dict):
                continue
            inputs = op.get("inputs") or []
            if not isinstance(inputs, list):
                inputs = []
            self._row(table,
                op.get("address", "?"),
                str(op.get("order", "")),
                op.get("op", "?"),
                varnode_text(op.get("output")),
                ", ".join(varnode_text(item) for item in inputs),
            )

        return self._capture(header) + "\n" + self._capture(table)

    def format_struct_suggestions(self, data: Dict[str, Any]) -> str:
        """Format the candidate struct layouts of a function."""
        result = data.get("result", {})
        if not isinstance(result, dict):
            return self._capture("[yellow]No struct suggestions available[/yellow]")

        function = result.get("function", {}) or {}
        if not isinstance(function, dict):
            function = {}
        suggestions = result.get("suggestions", []) or []
        if not isinstance(suggestions, list):
            suggestions = []

        header = (
            f"[cyan]{escape(str(function.get('name', '?')))}[/cyan] "
            f"@ {escape(str(function.get('address', '?')))}"
        )

        if not suggestions:
            return self._capture(header) + "\n" + self._capture("[yellow]No struct suggestions[/yellow]")

        parts = [self._capture(header)]
        for suggestion in suggestions:
            if not isinstance(suggestion, dict):
                continue
            fields = suggestion.get("fields", []) or []
            if not isinstance(fields, list):
                fields = []
            table = Table(
                title=(f"Struct at {suggestion.get('base', '?')} "
                       f"(size {suggestion.get('totalSize', 0)}, {suggestion.get('accesses', 0)} accesses)"),
                show_lines=False
            )
            table.add_column("Offset", style="cyan", justify="right")
            table.add_column("Size", style="yellow", justify="right")
            table.add_column("Accesses", style="green", justify="right")
            table.add_column("Type Hint", style="white")

            for field in fields:
                if not isinstance(field, dict):
                    continue
                self._row(table,
                    str(field.get("offset", 0)),
                    str(field.get("size", 0)),
                    str(field.get("accesses", 0)),
                    field.get("typeHint", "")
                )
            parts.append(self._capture(table))

        return "\n".join(parts)

    def format_patch_result(self, data: Dict[str, Any]) -> str:
        """Format the outcome of an assembly patch."""
        result = data.get("result", {})
        if not isinstance(result, dict):
            return self._capture("[yellow]No patch result available[/yellow]")

        applied = bool(result.get("applied"))
        lines = [
            f"[cyan]Address:[/cyan] {escape(str(result.get('address', '?')))}",
            f"[cyan]Assembly:[/cyan] {escape(str(result.get('assembly', '')))}",
            f"[cyan]Before:[/cyan] {escape(str(result.get('beforeHex', '')))}",
            f"[cyan]After:[/cyan] {escape(str(result.get('afterHex', '')))}",
            f"[cyan]Length:[/cyan] {escape(str(result.get('length', 0)))} bytes",
        ]
        if applied:
            lines.append("[green]Applied:[/green] yes, the program was patched")
        else:
            lines.append("[yellow]Applied:[/yellow] no, this was a dry run")

        return self._capture(Panel("\n".join(lines), title="Patch", border_style="blue"))

    def format_snapshot(self, data: Dict[str, Any]) -> str:
        """Format a decompilation snapshot."""
        result = data.get("result", {})
        if not isinstance(result, dict):
            return self._capture("[yellow]No snapshot available[/yellow]")

        lines = [
            f"[cyan]Function:[/cyan] {escape(str(result.get('functionName', '?')))}",
            f"[cyan]Address:[/cyan] {escape(str(result.get('functionAddress', '?')))}",
            f"[cyan]Timestamp:[/cyan] {escape(str(result.get('timestamp', '?')))}",
            f"[cyan]Lines:[/cyan] {escape(str(result.get('lines', 0)))}",
        ]
        return self._capture(Panel("\n".join(lines), title="Snapshot", border_style="blue"))

    def format_decompile_diff(self, data: Dict[str, Any]) -> str:
        """Format the diff between a snapshot and the current decompilation."""
        result = data.get("result", {})
        if not isinstance(result, dict):
            return self._capture("[yellow]No diff available[/yellow]")

        lines = result.get("lines", []) or []
        if not isinstance(lines, list):
            lines = []

        summary = (
            f"[cyan]Added:[/cyan] {escape(str(result.get('added', 0)))}  "
            f"[cyan]Removed:[/cyan] {escape(str(result.get('removed', 0)))}  "
            f"[cyan]Changed:[/cyan] {escape(str(result.get('changed', False)))}  "
            f"[cyan]Previous snapshot:[/cyan] {escape(str(result.get('previousTimestamp', '?')))}"
        )

        if not lines:
            return self._capture(summary) + "\n" + self._capture("[yellow]No differences[/yellow]")

        table = Table(title="Decompilation Diff", show_lines=False)
        table.add_column("Type", style="cyan", no_wrap=True)
        table.add_column("Before", style="dim", justify="right")
        table.add_column("After", style="dim", justify="right")
        table.add_column("Text", style="white", overflow="fold")

        for line in lines:
            if not isinstance(line, dict):
                continue
            before = line.get("beforeLine")
            after = line.get("afterLine")
            self._row(table,
                line.get("type", "?"),
                "" if before is None else str(before),
                "" if after is None else str(after),
                line.get("text", "")
            )

        return self._capture(summary) + "\n" + self._capture(table)

    def format_job_status(self, data: Dict[str, Any]) -> str:
        """Format the status of a background decompilation job."""
        result = data.get("result", {})
        if not isinstance(result, dict):
            return self._capture("[yellow]No job status available[/yellow]")

        status = str(result.get("status", "?"))
        color = {"done": "green", "failed": "red", "running": "cyan",
                 "cancelling": "yellow"}.get(status, "white")

        lines = [
            f"[cyan]Job:[/cyan] {escape(str(result.get('jobId', '?')))}",
            f"[cyan]Status:[/cyan] [{color}]{escape(status)}[/{color}]",
        ]
        error = result.get("error")
        if error:
            lines.append(f"[red]Error:[/red] {escape(str(error))}")

        payload = result.get("result")
        parts = [self._capture(Panel("\n".join(lines), title="Decompile Job", border_style="blue"))]

        if isinstance(payload, dict):
            decompilation = payload.get("decompilation")
            if isinstance(decompilation, str) and decompilation.strip():
                parts.append(self._capture(Syntax(
                    decompilation.strip(),
                    "c",
                    theme="monokai",
                    line_numbers=True,
                    word_wrap=False
                )))
        return "\n".join(parts)

    def format_search_results(self, data: Dict[str, Any]) -> str:
        """Format the hits of a unified search."""
        result = data.get("result", {})
        if not isinstance(result, dict):
            return self._capture("[yellow]No search results[/yellow]")

        hits = result.get("hits", []) or []
        if not isinstance(hits, list):
            hits = []
        counts = result.get("counts", {}) or {}
        kinds = result.get("kinds", []) or []
        if not isinstance(kinds, list):
            kinds = []

        summary = (
            f"[cyan]Query:[/cyan] {escape(str(result.get('query', '')))}  "
            f"[cyan]Hits:[/cyan] {escape(str(result.get('count', len(hits))))}  "
            f"[cyan]Kinds:[/cyan] {escape(', '.join(str(kind) for kind in kinds))}"
        )
        if isinstance(counts, dict) and counts:
            summary += "  [cyan]By kind:[/cyan] " + escape(
                ", ".join(f"{key}={value}" for key, value in counts.items()))

        if not hits:
            return self._capture(summary) + "\n" + self._capture("[yellow]No hits[/yellow]")

        table = Table(title=f"Search Results ({len(hits)})", show_lines=False)
        table.add_column("Kind", style="cyan", no_wrap=True)
        table.add_column("Name", style="green")
        table.add_column("Address", style="yellow", no_wrap=True)
        table.add_column("Snippet", style="white", overflow="fold")

        for hit in hits:
            if not isinstance(hit, dict):
                continue
            self._row(table,
                hit.get("kind", "?"),
                hit.get("name", "?"),
                hit.get("address", ""),
                hit.get("snippet", "")
            )

        return self._capture(summary) + "\n" + self._capture(table)

    def format_batch_result(self, data: Dict[str, Any]) -> str:
        """Format the outcome of a batch of analysis edits."""
        result = data.get("result", {})
        if not isinstance(result, dict):
            return self._capture("[yellow]No batch result available[/yellow]")

        results = result.get("results", []) or []
        if not isinstance(results, list):
            results = []

        summary = (
            f"[cyan]Applied:[/cyan] {escape(str(result.get('applied', 0)))}  "
            f"[cyan]Failed:[/cyan] {escape(str(result.get('failed', 0)))}  "
            f"[cyan]Rolled back:[/cyan] {escape(str(result.get('rolledBack', False)))}"
        )

        if not results:
            return self._capture(summary) + "\n" + self._capture("[yellow]No operations reported[/yellow]")

        table = Table(title="Batch Results", show_lines=False)
        table.add_column("#", style="dim", justify="right")
        table.add_column("Operation", style="cyan", no_wrap=True)
        table.add_column("OK", style="green", justify="center")
        table.add_column("Error", style="red", overflow="fold")

        for entry in results:
            if not isinstance(entry, dict):
                continue
            self._row(table,
                str(entry.get("index", "")),
                entry.get("op", "?"),
                "yes" if entry.get("ok") else "no",
                entry.get("error") or ""
            )

        return self._capture(summary) + "\n" + self._capture(table)

    def format_programs_list(self, data: Dict[str, Any]) -> str:
        """Format the list of programs of the project."""
        result = data.get("result", [])
        items = result if isinstance(result, list) else []

        meta = data.get("meta", {}) or {}
        if not isinstance(meta, dict):
            meta = {}
        total = meta.get("total", len(items))
        offset = meta.get("offset", 0)

        if not items:
            return self._capture("[yellow]No programs found[/yellow]")

        table = Table(title=f"Programs ({total} total)", show_lines=False)
        table.add_column("Name", style="green")
        table.add_column("Program ID", style="cyan", overflow="fold")
        table.add_column("Project", style="yellow")
        table.add_column("Open", style="green", justify="center")
        table.add_column("Path", style="dim", overflow="fold")

        for item in items:
            if not isinstance(item, dict):
                continue
            self._row(table,
                item.get("name", "?"),
                item.get("programId", "?"),
                item.get("project", ""),
                "yes" if item.get("isOpen") else "no",
                item.get("path", "")
            )

        if total > len(items):
            table.caption = f"Showing {offset + 1}-{offset + len(items)} of {total}"

        return self._capture(table)

    def format_undo_state(self, data: Dict[str, Any]) -> str:
        """Format the undo/redo state of the current program."""
        result = data.get("result", {})
        if not isinstance(result, dict):
            return self._capture("[yellow]No undo state available[/yellow]")

        undo_stack = result.get("undoStack", []) or []
        redo_stack = result.get("redoStack", []) or []
        if not isinstance(undo_stack, list):
            undo_stack = []
        if not isinstance(redo_stack, list):
            redo_stack = []

        lines = [
            f"[cyan]Can undo:[/cyan] {escape(str(result.get('canUndo', False)))}",
            f"[cyan]Can redo:[/cyan] {escape(str(result.get('canRedo', False)))}",
            f"[cyan]Next undo:[/cyan] {escape(str(result.get('undoName') or '-'))}",
            f"[cyan]Next redo:[/cyan] {escape(str(result.get('redoName') or '-'))}",
            f"[cyan]Undo stack:[/cyan] {len(undo_stack)}  [cyan]Redo stack:[/cyan] {len(redo_stack)}",
        ]
        parts = [self._capture(Panel("\n".join(lines), title="Undo State", border_style="blue"))]

        if undo_stack:
            tree = Tree("[cyan]Undo stack[/cyan]")
            for name in undo_stack:
                tree.add(Text(str(name)))
            parts.append(self._capture(tree))
        if redo_stack:
            tree = Tree("[cyan]Redo stack[/cyan]")
            for name in redo_stack:
                tree.add(Text(str(name)))
            parts.append(self._capture(tree))

        return "\n".join(parts)

    def format_undo_result(self, data: Dict[str, Any]) -> str:
        """Format the outcome of an undo or a redo."""
        result = data.get("result", {})
        if not isinstance(result, dict):
            return self._capture("[yellow]No undo result available[/yellow]")

        if isinstance(result.get("undone"), list):
            direction = "Undone"
            applied = result["undone"]
        elif isinstance(result.get("redone"), list):
            direction = "Redone"
            applied = result["redone"]
        else:
            direction = "Undo/Redo"
            applied = []

        lines = [f"[cyan]{direction}:[/cyan] {len(applied)} transaction(s)"]
        for name in applied:
            lines.append(f"  - {escape(str(name))}")
        lines.append(
            f"[cyan]Can undo:[/cyan] {escape(str(result.get('canUndo', False)))}  "
            f"[cyan]Can redo:[/cyan] {escape(str(result.get('canRedo', False)))}"
        )

        return self._capture(Panel("\n".join(lines), title=direction, border_style="blue"))

    def format_doctor(self, data: Dict[str, Any]) -> str:
        """Format the health report of the probed Ghidra instance(s)."""
        result = data.get("result", {})
        if not isinstance(result, dict):
            return self._capture("[yellow]No health report available[/yellow]")

        targets = result.get("targets", []) or []
        if not isinstance(targets, list):
            targets = []

        verdict = str(result.get("verdict", "?"))
        color = {"ok": "green", "degraded": "yellow", "failed": "red"}.get(verdict, "white")
        summary = (
            f"[cyan]Verdict:[/cyan] [{color}]{escape(verdict.upper())}[/{color}]  "
            f"[cyan]HTTP timeout:[/cyan] {escape(str(result.get('httpTimeout', '?')))}s  "
            f"[cyan]Decompile timeout:[/cyan] {escape(str(result.get('decompileTimeout', '?')))}s"
        )
        parts = [self._capture(summary)]

        bridge_version = result.get("bridgeVersion")
        if bridge_version:
            required = result.get("bridgeRequiredApiVersion")
            parts.append(self._capture(
                f"[cyan]MCP bridge:[/cyan] {escape(str(bridge_version))}"
                + (f"  [cyan]requires API:[/cyan] {escape(str(required))}" if required else "")
            ))
        recommended = result.get("recommendedTarget")
        if recommended:
            selected = result.get("selectedPort")
            parts.append(self._capture(
                f"[cyan]Instance with a program loaded:[/cyan] {escape(str(recommended))}"
                + (f"  [green](saved as default port {escape(str(selected))})[/green]"
                   if selected else "")
            ))

        if not targets:
            return "\n".join(parts)

        table = Table(title="Health", show_lines=False)
        table.add_column("Target", style="cyan", no_wrap=True)
        table.add_column("Plugin", style="green")
        table.add_column("API", style="green")
        table.add_column("Program", style="yellow", overflow="fold")
        table.add_column("Auth", style="magenta")
        table.add_column("Status", style="white", no_wrap=True)

        for target in targets:
            if not isinstance(target, dict):
                continue
            program = target.get("programName") or "(none loaded)"
            self._row(table,
                target.get("target", "?"),
                target.get("pluginVersion", "?"),
                target.get("apiVersion", "?"),
                program,
                target.get("authSummary", ""),
                target.get("status", "?")
            )
        parts.append(self._capture(table))

        for target in targets:
            if not isinstance(target, dict):
                continue
            errors = target.get("errors") or []
            if not isinstance(errors, list):
                continue
            for error in errors:
                parts.append(self._capture(
                    f"[red]{escape(str(target.get('target', '?')))}:[/red] {escape(str(error))}"))

        return "\n".join(parts)

    def format_error(self, error: Exception) -> str:
        """Format error message."""
        from ..client.exceptions import GhidraAPIError

        if isinstance(error, GhidraAPIError):
            return f"[red]Error [{escape(str(error.code))}]:[/red] {escape(str(error.message))}"

        return f"[red]Error:[/red] {escape(str(error))}"
