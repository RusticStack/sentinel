# Has the setup system of Windows start a program of ours: hive.py SYSTEM-HIVE COMMAND
import sys

import hivex

hive = hivex.Hivex(sys.argv[1], write=True)
setup = hive.node_get_child(hive.root(), "Setup")
command = (sys.argv[2] + "\0").encode("utf-16le")
hive.node_set_value(setup, {"key": "CmdLine", "t": 1, "value": command})
hive.commit(None)
