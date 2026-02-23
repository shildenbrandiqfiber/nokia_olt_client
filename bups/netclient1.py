from ncclient import manager
import sys
import os

NetDev = sys.argv[1]
NetPass = sys.argv[2]


# Nokia MF-8 Device Credentials
HOST = NetDev
PORT = 940
USER = 'cli_user'
PASSWORD = NetPass

# Example NETCONF Filter to get interface state
#netconf_filter = """
#<filter xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
#    <interfaces-state xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"/>
#</filter>
#"""

netconf_filter = """
<filter>
    <oper-data-format-cli-block>
        <cli-show>router interface "system"</cli-show>
        <cli-show>system security ssh</cli-show>
    </oper-data-format-cli-block>
</filter>
"""

def main():
    try:
        # Connect to the Nokia device
        with manager.connect(host=HOST, port=PORT, username=USER, 
                             password=PASSWORD, hostkey_verify=False,
                             device_params={'name': 'sros'}) as m:
            
            # Fetch configuration/state
            netconf_reply = m.get(filter=netconf_filter)
            print(netconf_reply.xml)

    except Exception as e:
        print(f"Error: {e}")

if __name__ == '__main__':
    main()

