# Has the boot manager of the installation medium wait for nothing and use the serial port: bcd.py BCD
import sys

import hivex

BOOT_MANAGER = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}"
SERIAL = "{0ce4991b-e6b3-4b16-b23c-5e0d9250e5d9}"
LOADER = 0x10200003
YES = b"\x01"

hive = hivex.Hivex(sys.argv[1], write=True)
objects = hive.node_get_child(hive.root(), "Objects")


def number(value):
    return value.to_bytes(8, "little")


def put(name, element, data):
    found = hive.node_get_child(objects, name)
    elements = hive.node_get_child(found, "Elements") or hive.node_add_child(found, "Elements")
    node = hive.node_get_child(elements, element) or hive.node_add_child(elements, element)
    hive.node_set_value(node, {"key": "Element", "t": 3, "value": data})


for node in hive.node_children(objects):
    about = hive.node_get_child(node, "Description")
    if hive.value_dword(hive.node_get_value(about, "Type")) == LOADER:
        name = hive.node_name(node)
        put(name, "16000020", YES)
        put(name, "260000b0", YES)
        put(name, "250000e0", number(1))
put(BOOT_MANAGER, "16000020", YES)
put(BOOT_MANAGER, "25000004", number(0))
if hive.node_get_child(objects, SERIAL) is None:
    node = hive.node_add_child(objects, SERIAL)
    about = hive.node_add_child(node, "Description")
    hive.node_set_value(about, {"key": "Type", "t": 4, "value": (0x20100000).to_bytes(4, "little")})
    hive.node_add_child(node, "Elements")
put(SERIAL, "16000020", YES)
put(SERIAL, "15000022", number(1))
put(SERIAL, "15000023", number(115200))
hive.commit(None)
