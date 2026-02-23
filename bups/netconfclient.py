from netconf_client.connect import connect_ssh
from netconf_client.ncclient import Manager

import sys
import os

NetDev = sys.argv[1]
NetPass = sys.argv[2]
NetPort=('940')
NetUsr=('cli_user')



with connect_ssh(host=NetDev,
                 port=NetPort,
                 username=NetUsr,
                 password=NetPass) as session:
    mgr = Manager(session, timeout=120)
    mgr.edit_config(target='running', '''
        <config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
          <service-alpha xmlns="http://example.com">
            <simple-string>Foo</simple-string>
          </service-alpha>
        </config>''')
    print(mgr.get_config(source='running').data_xml)
