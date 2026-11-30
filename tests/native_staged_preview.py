import ast
import inspect
import tempfile
import time
import tkinter as tk
from pathlib import Path
from tkinter import ttk
from unittest import mock

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk
import kryptlock_gui


with tempfile.TemporaryDirectory() as temp:
    root_path = Path(temp)
    folder = root_path / "folder"
    nested = folder / "nested"
    nested.mkdir(parents=True)
    (nested / "inside.txt").write_text("inside")
    other = root_path / "other"
    other.mkdir()
    (other / "second.txt").write_text("second")
    single = root_path / "single.txt"
    single.write_text("single")

    def verify_tk(root):
        notebook = next(widget for widget in root.winfo_children() if isinstance(widget, ttk.Notebook))
        tab = notebook.nametowidget(notebook.tabs()[0])
        frame = next(widget for widget in tab.winfo_children() if isinstance(widget, ttk.Frame))
        tree = next(widget for widget in frame.winfo_children() if isinstance(widget, ttk.Treeview))
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            root.update()
            roots = tree.get_children()
            if len(roots) == 3 and all(
                tree.item(child, "text") != "Loading folder contents..."
                for item in roots for child in tree.get_children(item)
            ):
                break
            time.sleep(0.01)
        roots = tree.get_children()
        assert [tree.item(item, "text") for item in roots] == [str(folder), str(other), str(single)]
        nested_item = tree.get_children(roots[0])[0]
        assert tree.item(nested_item, "text") == "nested/"
        assert tree.item(tree.get_children(nested_item)[0], "text") == "inside.txt"
        assert tree.item(tree.get_children(roots[1])[0], "text") == "second.txt"
        root.destroy()

    with mock.patch.object(tk.Tk, "mainloop", verify_tk):
        kryptlock_gui.launch_tkinter_gui(staged=[folder, other, single, folder])

    Gtk.init()
    source = ast.parse(inspect.getsource(kryptlock_gui.main))
    names = {"_stage_path", "_cancel_staged_previews", "on_clear"}
    methods = [node for node in ast.walk(source) if isinstance(node, ast.FunctionDef) and node.name in names]
    namespace = dict(vars(kryptlock_gui), Gtk=Gtk, Adw=Adw, GLib=GLib)
    exec(compile(ast.Module(body=methods, type_ignores=[]), "<staged preview>", "exec"), namespace)

    class Form:
        _stage_path = namespace["_stage_path"]
        _cancel_staged_previews = namespace["_cancel_staged_previews"]
        on_clear = namespace["on_clear"]

    form = Form()
    form.staged_files = []
    form.preview_jobs = []
    form.list_box = Gtk.ListBox()
    form._stage_path(folder)
    form._stage_path(other)
    form._stage_path(single)
    form._stage_path(folder)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        context = GLib.MainContext.default()
        while context.pending():
            context.iteration(False)
        row = form.list_box.get_first_child()
        box = row.get_child()
        labels = []
        child = box.get_first_child()
        while child:
            if isinstance(child, Gtk.Label):
                labels.append(child.get_text())
            child = child.get_next_sibling()
        if "inside.txt" in labels and "Loading folder contents..." not in labels:
            break
        time.sleep(0.01)
    assert labels == ["nested/", "inside.txt"]
    assert form.staged_files == [folder, other, single]
    form.on_clear(None)
    assert not form.staged_files and not form.preview_jobs
    assert form.list_box.get_first_child() is None
    form._stage_path(folder)
    job = form.preview_jobs[0]
    form.on_clear(None)
    assert job.is_set()
    deadline = time.monotonic() + 0.1
    while time.monotonic() < deadline:
        while context.pending():
            context.iteration(False)
        time.sleep(0.01)
    assert form.list_box.get_first_child() is None

print("GTK and Tk show staged folder contents without changing staged paths.")
