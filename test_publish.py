import base64
import csv
import io
import sys
import unittest
from pathlib import Path
import publish_jp as pub

def snapshot(rows):
    out = io.StringIO()
    fields = list(pub.upstream.REQUIRED_CSV_FIELDS)
    out.write("*vpn_servers\n#")
    writer = csv.DictWriter(out, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    for host, ip, country, proto, remote in rows:
        cfg = f"remote {remote} 443\nproto {proto}\ncipher AES-128-CBC\nauth SHA1\n<ca>\n-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n</ca>"
        writer.writerow(dict(HostName=host, IP=ip, CountryShort=country, Score=100, Speed=1000,
                             NumVpnSessions=1, OpenVPN_ConfigData_Base64=base64.b64encode(cfg.encode()).decode()))
    return out.getvalue()+"*\n"

class StrictPoolTests(unittest.TestCase):
    def test_only_eligible(self):
        rows=[("jp-one","1.1.1.1","JP","tcp","1.1.1.1"),
              ("public-vpn-test","8.8.8.8","JP","tcp","8.8.8.8"),
              ("kr","8.8.4.4","KR","tcp","8.8.4.4"),
              ("udp","9.9.9.9","JP","udp","9.9.9.9"),
              ("mismatch","1.0.0.1","JP","tcp","8.8.8.8"),
              ("local","127.0.0.1","JP","tcp","127.0.0.1"),
              ("hosting","208.67.222.222","JP","tcp","208.67.222.222"),
              ("unknown","208.67.220.220","JP","tcp","208.67.220.220"),
              ("proxy","94.140.14.14","JP","tcp","94.140.14.14")]
        flags={ip: {"hosting":False,"proxy":False} for _,ip,*_ in rows}
        flags["208.67.222.222"]["hosting"]=True
        flags["208.67.220.220"]=None
        flags["94.140.14.14"]["proxy"]=True
        nodes=pub.build(snapshot(rows),flags)
        self.assertEqual([p["server"] for p in nodes],["1.1.1.1"])
        self.assertEqual(nodes[0]["proto"],"tcp")
    def test_unknown_fails(self):
        with self.assertRaises(RuntimeError):
            pub.build(snapshot([("node","1.1.1.1","JP","tcp","1.1.1.1")]),{})
if __name__=="__main__": unittest.main()
