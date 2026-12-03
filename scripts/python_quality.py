#!/usr/bin/env python3
"""Read-only Python AST checks for selected code-quality and security hazards."""
from __future__ import annotations
import argparse
import ast
import json
from pathlib import Path

SKIP={".git","node_modules",".venv","venv","private","dist","build","__pycache__"}
MAX_BYTES=512*1024


class Visitor(ast.NodeVisitor):
    def __init__(self,path):self.path=path;self.findings=[]
    def add(self,node,rule,severity,message):self.findings.append({"path":self.path,"line":getattr(node,"lineno",1),"rule":rule,"severity":severity,"message":message})
    def visit_ExceptHandler(self,node):
        if node.type is None:self.add(node,"bare-except","warning","Bare except catches process-level exceptions; catch expected types.")
        elif isinstance(node.type,ast.Name) and node.type.id in {"Exception","BaseException"}:
            sev="high" if node.type.id=="BaseException" else "warning"
            self.add(node,"broad-except",sev,f"Catching {node.type.id} can hide unrelated failures; verify this boundary.")
        if len(node.body)==1 and isinstance(node.body[0],ast.Pass):self.add(node,"empty-except","high","Exception is discarded without recovery or reporting.")
        self.generic_visit(node)
    def visit_FunctionDef(self,node):self._defaults(node);self.generic_visit(node)
    def visit_AsyncFunctionDef(self,node):self._defaults(node);self.generic_visit(node)
    def _defaults(self,node):
        defaults=node.args.defaults
        for arg,default in zip(node.args.args[-len(defaults):] if defaults else [],defaults):
            if isinstance(default,(ast.List,ast.Dict,ast.Set)):
                self.add(default,"mutable-default","warning",f"Parameter {arg.arg} uses a mutable default shared across calls.")
    def visit_Call(self,node):
        if isinstance(node.func,ast.Name) and node.func.id in {"eval","exec"}:self.add(node,"dynamic-eval","high",f"{node.func.id} executes dynamic text; trace the source and replace if untrusted.")
        if isinstance(node.func,ast.Attribute) and node.func.attr=="loads" and isinstance(node.func.value,ast.Name) and node.func.value.id=="pickle":self.add(node,"pickle-loads","high","pickle.loads can execute code from untrusted serialized input.")
        if isinstance(node.func,ast.Attribute) and node.func.attr in {"run","Popen","call","check_call","check_output"} and any(k.arg=="shell" and isinstance(k.value,ast.Constant) and k.value.value is True for k in node.keywords):
            self.add(node,"subprocess-shell-true","high","Shell invocation combines command data with a shell; validate or avoid untrusted input.")
        self.generic_visit(node)


def scan(root:Path)->list[dict]:
    files=[root] if root.is_file() else sorted(p for p in root.rglob("*.py") if not p.is_symlink() and not any(part in SKIP for part in p.relative_to(root).parts))
    findings=[]
    for path in files:
        if path.suffix!=".py":continue
        rel=path.name if root.is_file() else path.relative_to(root).as_posix()
        try:
            if path.stat().st_size>MAX_BYTES:
                findings.append({"path":rel,"line":1,"rule":"file-too-large","severity":"info","message":"Skipped file above 512 KiB."});continue
            text=path.read_text(encoding="utf-8")
        except (OSError,UnicodeDecodeError):
            findings.append({"path":rel,"line":1,"rule":"unreadable","severity":"warning","message":"Could not read UTF-8 source; contents omitted."});continue
        try:tree=ast.parse(text,filename=rel)
        except SyntaxError as exc:
            findings.append({"path":rel,"line":exc.lineno or 1,"rule":"syntax-error","severity":"high","message":"Python parser rejected this file; inspect the syntax error locally."});continue
        visitor=Visitor(rel);visitor.visit(tree);findings.extend(visitor.findings)
    order={"high":0,"warning":1,"info":2}
    return sorted(findings,key=lambda f:(f["path"],f["line"],order[f["severity"]],f["rule"]))


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("path",type=Path);parser.add_argument("--format",choices=["json","text"],default="text");parser.add_argument("--fail-on",choices=["none","warning","high"],default="high");args=parser.parse_args()
    if not args.path.exists():parser.error("path does not exist")
    findings=scan(args.path)
    if args.format=="json":print(json.dumps({"findings":findings,"files_scanned":"Python AST only; no source executed"},indent=2))
    elif not findings:print("No configured static patterns found. This is not a security certification.")
    else:
        for item in findings:print(f"{item['path']}:{item['line']}: {item['severity']} {item['rule']}: {item['message']}")
    if args.fail_on=="none":return 0
    threshold={"high":0,"warning":1}[args.fail_on]
    return 1 if any({"high":0,"warning":1,"info":2}[x["severity"]]<=threshold for x in findings) else 0


if __name__=="__main__":raise SystemExit(main())
