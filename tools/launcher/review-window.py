"""Display one prepared request. Anonymous standard I/O belongs to its Launcher."""
import json
import sys

import gi
gi.require_version('Gtk', '4.0')
from gi.repository import Gdk, GLib, Gtk

text = json.loads(sys.stdin.buffer.readline())
if not isinstance(text, str) or not Gtk.init_check() or Gdk.Display.get_default() is None:
    sys.exit(2)
loop = GLib.MainLoop()
choice = None


def finish(value=None):
    global choice
    choice = value
    loop.quit()
    return True


policy_change = text.startswith("Session policy change | ")
window = Gtk.Window(title="Parametric — Session policy change" if policy_change else "Parametric — Request-bound operator review")
window.set_default_size(780, 620)
box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
view = Gtk.TextView(editable=False, cursor_visible=False, monospace=True, wrap_mode=Gtk.WrapMode.CHAR)
view.get_buffer().set_text(text)
scroll = Gtk.ScrolledWindow(vexpand=True)
scroll.set_child(view)
box.append(scroll)
actions = Gtk.Box(spacing=12)
labels = ("Cancel", "Confirm policy change") if policy_change else ("Deny", "Approve")
for label, key in zip(labels, ("N", "Y")):
    label += f" ({key})"
    button = Gtk.Button(label=label, receives_default=False)
    button.connect("clicked", lambda _, k=key: finish(k))
    actions.append(button)
box.append(actions)
window.set_child(box)
keys = Gtk.EventControllerKey()
def key_pressed(_, key, code, modifiers):
    if modifiers & (Gdk.ModifierType.CONTROL_MASK | Gdk.ModifierType.ALT_MASK):
        return False
    char = Gdk.keyval_name(key)
    return finish(char.upper()) if char in ("Y", "y", "N", "n") else False
keys.connect("key-pressed", key_pressed)
window.add_controller(keys)
window.connect("close-request", lambda _: finish("N"))
GLib.io_add_watch(0, GLib.PRIORITY_DEFAULT, GLib.IO_HUP | GLib.IO_ERR | GLib.IO_IN,
                  lambda *_: finish())
window.present()
view.grab_focus()
loop.run()
if choice:
    print(choice, flush=True)
