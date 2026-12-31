#!/usr/bin/env python3

import ast
from shutil import copyfile
import yaml
import datetime
import os
import sys
import argparse
from collections import OrderedDict
import copy

""""
Testbed Processing

Requirement:
    python version: 2.X
    python package: PyYAML 3.12 (or later)

PyYaml Install Instructions:
    [1] Download PyYAML from https://pyyaml.org/wiki/PyYAML
    [2] Unpack the archive
    [3] Install the package by executing (python setup.py install)
    [4] Test if installation was successful (python setup.py test)

Usage:
    put TestbedProcessing.py and testbed.yaml under sonic-mgmt/ansible
    python TestbedProcessing.py
    python TestbedProcessing.py -i testbed.yaml

Arguments:
    -i : the testbed.yaml file to parse
    -basedir : the basedir for the project
    -backupdir : the backup directory for the files

Script Procedure
    [1] Backup the files we will be copying
    [2] Load testbed.yaml into dictionaries for easy processing
    [3] Generate the files via methods defined below
"""

# ARGUMENTS TO PARSE
parser = argparse.ArgumentParser(description="Process testbed.yml file")
parser.add_argument('-i', help='a file for the testbed processing script',
                    nargs="?", default="testbed-new.yaml")
parser.add_argument(
    '-basedir', help='base directory to find the files, points to /sonic-mgmt/ansible', default="")
parser.add_argument(
    '-backupdir',
    help='backup directory to store files,  points to /sonic-mgmt/ansible/backup', nargs="?", default="backup")
parser.add_argument(
    '-yaml', help='make lab and veos file in YAML format', action='store_true')
args = parser.parse_args()

# FILES TO BACKUP
main_file = "group_vars/vm_host/main.yml"
vmHostCreds_file = "group_vars/vm_host/creds.yml"
labLinks_file = "files/sonic_lab_links.csv"
testbed_file = "testbed.yaml"
devices_file = "files/sonic_lab_devices.csv"
console_links_file = "files/sonic_lab_console_links.csv"
eosCred_file = "group_vars/eos/creds.yml"
fanoutSecrets_file = "group_vars/fanout/secrets.yml"
labYml_file = "group_vars/lab/lab.yml"
labPduLinks_file = "files/sonic_lab_pdu_links.csv"
labSecrets_file = "group_vars/lab/secrets.yml"
lab_file = "lab"
inventory_file = "inventory"
dockerRegistry_file = "vars/docker_registry.yml"
veos_file = "veos"
# the number of host_var files vary. therefore, backup process creates a list of all files under host_vars folder,
# iterates through the list, and copies them to backup directory

# Backup List
# backupList does not encompass host_var files because the number of host_var files vary.
# therefore, backup process creates a list of all files under host_vars folder, iterates through the list,
# and copies them to backup directory
backupList = []
backupList.append(main_file)
backupList.append(vmHostCreds_file)
backupList.append(labLinks_file)
backupList.append(testbed_file)
backupList.append(devices_file)
backupList.append(console_links_file)
backupList.append(eosCred_file)
backupList.append(fanoutSecrets_file)
backupList.append(labSecrets_file)
backupList.append(labYml_file)
backupList.append(labPduLinks_file)
backupList.append(lab_file)
backupList.append(inventory_file)
backupList.append(dockerRegistry_file)
backupList.append(veos_file)

# Backup Directories
now = datetime.datetime.now()
timestamp = str(now.month) + "_" + str(now.day) + "_" + str(now.year) + \
    "_" + str(now.hour) + str(now.minute) + "_" + str(now.second)
# create folder in backup directory labeled with the current timestamp
os.makedirs(args.backupdir + "/" + timestamp)
# create files folder under the timestamped folder
os.makedirs(args.backupdir + "/" + timestamp + "/files")
# create host_vars folder under the timestamped folder
os.makedirs(args.backupdir + "/" + timestamp + "/host_vars")
# create group_vars folder under the timestamped folder
os.makedirs(args.backupdir + "/" + timestamp + "/group_vars")
# create group_vars/eos folder under the timestamped folder
os.makedirs(args.backupdir + "/" + timestamp + "/group_vars/eos")
# create group_vars/fanout folder under the timestamped folder
os.makedirs(args.backupdir + "/" + timestamp + "/group_vars/fanout")
# create group_vars/lab folder under the timestamped folder
os.makedirs(args.backupdir + "/" + timestamp + "/group_vars/lab")
# create group_vars/vm_host folder under the timestamped folder
os.makedirs(args.backupdir + "/" + timestamp + "/group_vars/vm_host")
# create vars folder under the timestamped folder
os.makedirs(args.backupdir + "/" + timestamp + "/vars")

"""
represent_none(self, _)
modifies yaml to replace null values with blanks
SOURCE: https://stackoverflow.com/questions/37200150/can-i-dump-blank-instead-of-null-in-yaml-pyyaml/37201633#3720163
"""


def represent_none(self, _):
    return self.represent_scalar('tag:yaml.org,2002:null', '')


yaml.add_representer(type(None), represent_none)


"""
generateDictionary(data, result, category)
@:parameter data - the dictionary to iterate through
@:parameter result - the resulting dictionary
Generates the dictionaries that are used when creating csv, yml, or text files
"""


def generateDictionary(data, result, category):
    for key, value in data[category].items():
        result.update({key: value})


"""
makeMain(data, outfile)
@:parameter data - the dictionary to look through
@:parameter outfile - the file to write to
makeMain generates the vm_host/main.yml file
it pulls two sets of information; dictionary data and proxy data
"""


def makeMain(data, outfile):
    veos = data
    dictData = {
        "root_path": veos.get("root_path"),
        "vm_images_url": veos.get("vm_images_url"),
        "cd_image_filename": veos.get("cd_image_filename"),
        "hdd_image_filename": veos.get("hdd_image_filename"),
        "skip_image_downloading": veos.get("skip_image_downloading"),
        "vm_console_base": veos.get("vm_console_base"),
        "memory": veos.get("memory"),
        "max_fp_num": veos.get("max_fp_num"),
        "ptf_bp_ip": veos.get("ptf_bp_ip"),
        "ptf_bp_ipv6": veos.get("ptf_bp_ipv6")
    }
    proxy = {
        "proxy_env": {
            "http_proxy": veos.get("proxy_env").get("http_proxy"),
            "https_proxy": veos.get("proxy_env").get("https_proxy")
        }
    }
    with open(outfile, "w") as toWrite:
        toWrite.write("supported_vm_types: [ 'veos', 'ceos', 'vsonic', 'csonic' ]\n"),
        yaml.dump(dictData, stream=toWrite, default_flow_style=False)
        toWrite.write("# proxy\n")
        yaml.dump(proxy, stream=toWrite, default_flow_style=False)


"""
makeVMHost_cred(data, outfile)
@:parameter data - the dictionary to look for (in this case: veos)
@:parameter outfile - the file to write to
generates /group_vars/vm_host/creds.yml
pulls ansible_user, ansible_password, ansible_become_pass from vm_host_ansible into a dictionary
"""


def makeVMHostCreds(data, outfile):
    veos = data
    result = {
        "ansible_user": veos.get("vm_host_ansible").get("ansible_user"),
        "ansible_password": veos.get("vm_host_ansible").get("ansible_password"),
        "ansible_become_pass": veos.get("vm_host_ansible").get("ansible_become_pass"),
        "vm_host_user": veos.get("vm_host_ansible").get("ansible_user"),
        "vm_host_password": veos.get("vm_host_ansible").get("ansible_password"),
        "vm_host_become_password": veos.get("vm_host_ansible").get("ansible_become_pass")
    }
    with open(outfile, "w") as toWrite:
        toWrite.write("---\n")
        yaml.dump(result, stream=toWrite, default_flow_style=False)


"""
makeSonicLabDevices(data, outfile)
@:parameter data - the dictionary to look through (devices dictionary)
@:parameter outfile - the file to write to
generates files/sonic_lab_devices.csv by pulling hostname, managementIP, hwsku, type,
protocol, os and auth_type
error handling: checks if attribute values are None type or string "None"
"""


def makeSonicLabDevices(data, outfile):
    csv_columns = "Hostname,ManagementIp,HwSku,Type,Protocol,Os,AuthType"
    topology = data
    csv_file = outfile

    try:
        with open(csv_file, "w") as f:
            f.write(csv_columns + "\n")
            for device, deviceDetails in topology.items():
                hostname = device
                managementIP = str(deviceDetails.get(
                    "ansible").get("ansible_host"))
                hwsku = deviceDetails.get("hwsku")
                # DevSonic, server, FanoutRoot etc
                devType = deviceDetails.get("device_type")
                # ssh, snmp, telnet etc
                protocol = deviceDetails.get("protocol")
                # sonic, eos, ubuntu etc
                deviceOs = deviceDetails.get("os")
                # tacacs etc
                authType = deviceDetails.get("auth_type")
                # catch empty values
                if not managementIP:
                    managementIP = ""
                if not hwsku:
                    hwsku = ""
                if not devType:
                    devType = ""
                if not protocol:
                    protocol = ""
                if not deviceOs:
                    deviceOs = ""
                if not authType:
                    authType = ""

                row = hostname + "," + managementIP + "," + hwsku + "," + \
                    devType + "," + protocol + "," + deviceOs + "," + authType
                f.write(row + "\n")
    except IOError:
        print("I/O error: makeSonicLabDevices")


"""
makeSonicLabConsoleLinks(data, outfile)
@:parameter data - the dictionary to look through (devices dictionary)
@:parameter outfile - the file to write to
generates files/sonic_lab_console_links.csv
"""


def makeSonicLabConsoleLinks(data, outfile):
    def fill_missing_fields(data, template):
        """Returns a copy of `data` with missing fields from `template` \
                filled with empty strings."""
        filled_data = copy.deepcopy(OrderedDict(template))  # Preserve the order

        for key in template:
            filled_data[key] = str(data.get(key)) if data.get(key) is not None else ''

        return filled_data

    devices = data
    csv_file = outfile
    # folding this line inserts unwanted spaces
    csv_columns = "StartDevice,StartPort,EndDevice,Console_type,Console_menu_type,Proxy,BaudRate,DirectSSHPort"
    console_info_template = OrderedDict({
        "start_device": "",
        "start_port": "",
        "end_device": "",
        "console_type": "",
        "console_menu_type": "",
        "proxy": "",
        "baud_rate": "",
        "direct_ssh_port": ""})
    try:
        with open(csv_file, "w") as f:
            f.write(csv_columns + "\n")
            for device, deviceDetails in devices.items():
                console_info = deviceDetails.get("console_info")
                if not console_info:
                    continue

                result = fill_missing_fields(console_info, console_info_template)

                row = ','.join(list(result.values()))
                f.write(row + "\n")
    except IOError:
        print("I/O error: makeSonicLabConsoleLinks")


"""
makeTestbed(data, outfile)
@:parameter data - the dictionary to look through (devices dictionary)
@:parameter outfile - the file to write to
generates /testbed.yaml by pulling confName, groupName, topo, ptf_image_name,
                                  ptf_ip, ptf_ipv6, server, vm_base, dut, and comment
error handling: checks if attribute values are None type or string "None"
"""


def makeTestbed(data, outfile):
    csv_columns = ("# conf-name,group-name,topo,ptf_image_name,ptf,ptf_ip,ptf_ipv6,server,vm_base,dut,comment,"
                   "use_converged_peers")
    topology = data
    csv_file = outfile

    try:
        with open(csv_file, "w") as f:
            f.write(csv_columns + "\n")
            for group, groupDetails in topology.items():
                confName = group
                groupName = groupDetails.get("group-name")
                topo = groupDetails.get("topo")
                ptf_image_name = groupDetails.get("ptf_image_name")
                ptf_ip = groupDetails.get("ptf_ip")
                ptf_ipv6 = groupDetails.get("ptf_ipv6")
                server = groupDetails.get("server")
                vm_base = groupDetails.get("vm_base")
                dut = groupDetails.get("dut")
                ptf = groupDetails.get("ptf")
                comment = groupDetails.get("comment")
                use_converged_peers = str(groupDetails.get("use_converged_peers", False)).lower()

                # catch empty types
                if not groupName:
                    groupName = ""
                if not topo:
                    topo = ""
                if not ptf_image_name:
                    ptf_image_name = ""
                if not ptf_ip:
                    ptf_ip = ""
                if not ptf_ipv6:
                    ptf_ipv6 = ""
                if not server:
                    server = ""
                if not vm_base:
                    vm_base = ""
                if not dut:
                    dut = ""
                if not ptf:
                    ptf = ""
                if not comment:
                    comment = ""
                # dut is a list for multi-dut testbed, convert it to string
                if type(dut) is not str:
                    dut = dut.__str__()
                dut = dut.replace(",", ";")
                dut = dut.replace(" ", "")

                row = confName + "," + groupName + "," + topo + "," + ptf_image_name + "," + ptf + \
                    "," + ptf_ip + "," + ptf_ipv6 + "," + server + \
                    "," + vm_base + "," + dut + "," + comment + "," + use_converged_peers
                f.write(row + "\n")
    except IOError:
        print("I/O error: issue creating testbed.yaml")


"""
makeSonicLabLinks(data, outfile)
@:parameter data - the dictionary to look through (devices dictionary)
@:parameter outfile - the file to write to
generates /files/sonic_lab_links.csv by pulling startPort, endPort, bandWidth, vlanID, vlanMode
error handling: checks if attribute values are None type or string "None"
"""


def makeSonicLabLinks(data, outfile):
    csv_columns = "StartDevice,StartPort,EndDevice,EndPort,BandWidth,VlanID,VlanMode,AutoNeg,SlotId"
    topology = data
    csv_file = outfile

    try:
        with open(csv_file, "w") as f:
            f.write(csv_columns + "\n")
            for key, item in topology.items():
                startDevice = key
                interfacesDetails = item.get("interfaces")
                if not interfacesDetails:
                    continue

                for startPort, element in interfacesDetails.items():
                    startPort = startPort
                    endDevice = element.get("EndDevice")
                    endPort = element.get("EndPort")
                    bandWidth = element.get("Bandwidth")
                    vlanID = element.get("VlanID")
                    vlanMode = element.get("VlanMode")
                    AutoNeg = element.get("AutoNeg")
                    slotId = element.get("SlotId")

                    # catch empty values
                    if not endDevice:
                        endDevice = ""
                    if not endPort:
                        endPort = ""
                    if not bandWidth:
                        bandWidth = ""
                    if not vlanID:
                        vlanID = ""
                    if not vlanMode:
                        vlanMode = ""
                    if not slotId:
                        slotId = ""
                    if not AutoNeg:
                        AutoNeg = ""

                    row = startDevice + "," + startPort + "," + endDevice + "," + \
                        endPort + "," + str(bandWidth) + \
                        "," + str(vlanID) + "," + vlanMode + \
                        "," + str(AutoNeg) + \
                        "," + str(slotId)
                    f.write(row + "\n")
    except IOError:
        print("I/O error: issue creating sonic_lab_links.csv")


"""
makeEOS_creds(data, outfile)
@:parameter data - the dictionary to look through
@:parameter outfile - the file to write to
Generate /group_vars/eos/creds.yml
Works by looking through veos dictionary and pulling ansible_user and ansible_password under eos_ansible
"""


def makeEOSCreds(data, outfile):
    veos = data
    result = {
        "ansible_user": veos.get("eos_ansible").get("ansible_user"),
        "ansible_password": veos.get("eos_ansible").get("ansible_password")
    }
    with open(outfile, "w") as toWrite:
        toWrite.write("---\n")
        yaml.dump(result, stream=toWrite, default_flow_style=False)


"""
makeFanout_secrets(data, outfile)
@:parameter data - reads from devices dictionary
@:parameter outfile - the file to write to
Makes /group_vars/fanout/secrets.yml
Finds the fanout secret credentials by using "fanout" as the value to search for under device_type
Under github and personal topology configuration, there is only one designated fanout switch credential
"""


def makeFanoutSecrets(data, outfile):
    devices = data
    result = dict()

    for key, value in devices.items():
        if "fanout" in value.get("device_type").lower():
            result.update({"ansible_ssh_user": value.get("ansible").get("ansible_ssh_user")})
            result.update({"ansible_ssh_pass": value.get("ansible").get("ansible_ssh_pass")})
            result.update({"fanout_network_user": value.get("ansible").get("fanout_network_user")})
            result.update({"fanout_network_password": value.get("ansible").get("fanout_network_password")})
            result.update({"fanout_shell_user": value.get("ansible").get("ansible_ssh_user")})
            result.update({"fanout_shell_password": value.get("ansible").get("ansible_ssh_pass")})

    with open(outfile, "w") as toWrite:
        yaml.dump(result, stream=toWrite, default_flow_style=False)


"""
makeLab_secrets(data, outfile)
@:parameter data - reads from devices dictionary
@:parameter outfile - the file to write to
Makes /group_vars/lab/secrets.yml
Finds the lab device to generate the secret.yml file using "server" as the value to search for under device_type
Under github and personal topology configuration, there is only one designated lab server
"""


def makeLabSecrets(data, outfile):
    devices = data
    result = dict()

    for key, value in devices.items():
        if "server" in value.get("device_type").lower():
            result.update({"ansible_ssh_pass": value.get(
                "ansible").get("ansible_ssh_pass")})
            result.update({"ansible_become_pass": value.get(
                "ansible").get("ansible_become_pass")})
            result.update({"sonicadmin_user": value.get(
                "ansible").get("sonicadmin_user")})
            result.update({"sonicadmin_password": value.get(
                "ansible").get("sonicadmin_password")})
            result.update({"sonicadmin_initial_password": value.get(
                "ansible").get("sonicadmin_initial_password")})

        if "serialconsole" in str(value.get("device_type")).lower():
            result["console_login"] = value.get("console_login")

    with open(outfile, "w") as toWrite:
        yaml.dump(result, stream=toWrite, default_flow_style=False)


"""
makeLab(data, veos, devices, outfile)
@:parameter data - reads from devices-groups, this helps separate the function into 3 components; children, host, vars
@:parameter devices - reads from devices
@:parameter testbed - reads from testbed (to accomodate for PTF container(s))
@:parameter outfile - writes to lab
"""


def makeLab(data, devices, testbed, outfile):
    deviceGroup = data
    start_switchid = 0
    with open(outfile, "w") as toWrite:
        for key, value in deviceGroup.items():
            # children section
            if "children" in value:
                toWrite.write("[" + key + ":children]\n")
                for child in value.get("children"):
                    toWrite.write(child + "\n")
                toWrite.write("\n")

            # host section
            if "host" in value:
                toWrite.write("[" + key + "]\n")
                for host in value.get("host"):
                    entry = host

                    if host.lower() in devices:
                        dev = devices.get(host.lower())
                    elif host.lower() in testbed:
                        dev = testbed.get(host.lower())
                    else:
                        dev = None

                    try:
                        ansible_hostv6 = dev.get(
                            "ansible").get("ansible_hostv6")
                        entry += "\tansible_hostv6=" + \
                            ansible_hostv6.split("/")[0]
                    except Exception:
                        print("\t\t" + host + ": ansible_hostv6 not found")

                    if "ptf" in key:
                        try:  # get ansible host
                            ansible_host = dev.get(
                                "ansible").get("ansible_host")
                            entry += "\tansible_host=" + \
                                ansible_host.split("/")[0]
                        except Exception:
                            print("\t\t" + host + ": ansible_host not found")

                        if ansible_host:
                            try:  # get ansible ssh username
                                ansible_ssh_user = dev.get(
                                    "ansible").get("ansible_ssh_user")
                                entry += "\tansible_ssh_user=" + ansible_ssh_user
                            except Exception:
                                print("\t\t" + host +
                                      ": ansible_ssh_user not found")

                            try:  # get ansible ssh pass
                                ansible_ssh_pass = dev.get(
                                    "ansible").get("ansible_ssh_pass")
                                entry += "\tansible_ssh_pass=" + ansible_ssh_pass
                            except Exception:
                                print("\t\t" + host +
                                      ": ansible_ssh_pass not found")
                    else:  # not ptf container
                        try:  # get ansible host
                            ansible_host = dev.get(
                                "ansible").get("ansible_host")
                            entry += "\tansible_host=" + \
                                ansible_host.split("/")[0]
                        except Exception:
                            print("\t\t" + host + ": ansible_host not found")

                        if ansible_host:
                            try:  # get ansible ssh username
                                ansible_ssh_user = dev.get(
                                    "ansible").get("ansible_ssh_user")
                                entry += "\tansible_ssh_user=" + ansible_ssh_user
                            except Exception:
                                print("\t\t" + host +
                                      ": ansible_ssh_user not found")

                            try:  # get ansible ssh pass
                                ansible_ssh_pass = dev.get(
                                    "ansible").get("ansible_ssh_pass")
                                entry += "\tansible_ssh_pass=" + ansible_ssh_pass
                            except Exception:
                                print("\t\t" + host +
                                      ": ansible_ssh_pass not found")
                        try:  # get hwsku
                            hwsku = dev.get("hwsku")
                            if hwsku is not None:
                                entry += "\thwsku=" + hwsku
                        except AttributeError:
                            print("\t\t" + host + ": hwsku not found")

                        try:  # get card_type
                            card_type = dev.get("card_type")
                            if card_type is not None:
                                entry += "\tcard_type=" + card_type
                        except AttributeError:
                            print("\t\t" + host + ": card_type not found")

                        try:  # get num_fabric_asics
                            num_fabric_asics = dev.get("num_fabric_asics")
                            if num_fabric_asics is not None:
                                entry += "\tnum_fabric_asics=" + \
                                    str(num_fabric_asics)
                        except AttributeError:
                            print("\t\t" + host + " num_fabric_asics not found")

                        try:  # get num_asics
                            num_asics = dev.get("num_asics")
                            if num_asics is not None:
                                num_asics = int(num_asics)
                                entry += "\tnum_asics=" + str(num_asics)
                        except AttributeError:
                            print("\t\t" + host + " num_asics not found")

                        if card_type != 'supervisor':
                            entry += "\tstart_switchid=" + str(start_switchid)
                            if num_asics is not None:
                                start_switchid += int(num_asics)
                            else:
                                start_switchid += 1

                        try:  # get frontend_asics
                            frontend_asics = dev.get("frontend_asics")
                            if frontend_asics is not None:
                                entry += "\tfrontend_asics=\"" + frontend_asics.__str__() + "\""
                        except AttributeError:
                            print("\t\t" + host + ": frontend_asics not found")

                        try:  # get asics_host_ip
                            asics_host_ip = dev.get("asics_host_ip")
                            if asics_host_ip is not None:
                                entry += " \tasics_host_ip=" + \
                                    str(asics_host_ip)
                        except AttributeError:
                            print("\t\t" + host + " asics_host_ip not found")

                        try:  # get asics_host_ipv6
                            asics_host_ipv6 = dev.get("asics_host_ipv6")
                            if asics_host_ipv6 is not None:
                                entry += "\tasics_host_ipv6=" + \
                                    str(asics_host_ipv6)
                        except AttributeError:
                            print("\t\t" + host + " asics_host_ipv6 not found")

                        try:  # get switch_type
                            switch_type = dev.get("switch_type")
                            if switch_type is not None:
                                entry += "\tswitch_type=" + str(switch_type)
                                if switch_type == 'fabric' and card_type == 'supervisor':
                                    # Add switchids for fabric asics
                                    # switchids, single asic example "[4]", 3 asic example "[4,6,8]"
                                    switchids = dev.get("switchids")
                                    if switchids:
                                        entry += "\tswitchids=\"" + str(switchids) + "\""

                                if switch_type == 'voq' and card_type != 'supervisor':
                                    if num_asics is None:
                                        num_asics = 1

                                    # All fields are a list. For single asic the list is of size 1.
                                    # switchids, single asic example "[4]", 3 asic example "[4,6,8]"
                                    switchids = dev.get("switchids")
                                    # voq_inband_ip
                                    voq_inband_ip = dev.get("voq_inband_ip")
                                    voq_inband_ipv6 = dev.get(
                                        "voq_inband_ipv6")           # voq_inband_ipv6
                                    voq_inband_intf = dev.get(
                                        "voq_inband_intf")           # voq_inband_intf
                                    voq_inband_type = dev.get(
                                        "voq_inband_type")           # voq_inband_type
                                    # max cores
                                    max_cores = dev.get("max_cores")
                                    # loopback4096_ip
                                    lo4096_ip = dev.get("loopback4096_ip")
                                    # loopback4096_ipv6
                                    lo4096_ipv6 = dev.get("loopback4096_ipv6")
                                    # number of cores per asic - to be used in calculating the switchids,
                                    # assuming to be the same for all linecards
                                    num_cores_per_asic = dev.get(
                                        "num_cores_per_asic", 1)

                                    # Add fields
                                    if switchids is None:
                                        switchids = [
                                            start_switchid +
                                            (asic_id * num_cores_per_asic) for asic_id in range(num_asics)]
                                    entry += "\tswitchids=\"" + str(switchids) + "\""

                                    if voq_inband_ip is not None:
                                        entry += "\tvoq_inband_ip=\"" + \
                                            str(voq_inband_ip) + "\""

                                    if voq_inband_ipv6 is not None:
                                        entry += "\tvoq_inband_ipv6=\"" + \
                                            str(voq_inband_ipv6) + "\""

                                    if voq_inband_intf is not None:
                                        entry += "\tvoq_inband_intf=\"" + \
                                            str(voq_inband_intf) + "\""

                                    if voq_inband_type is not None:
                                        entry += "\tvoq_inband_type=" + voq_inband_type

                                    if max_cores is None:
                                        max_cores = 48
                                    entry += "\tmax_cores=" + str(max_cores)

                                    if lo4096_ip is None:
                                        lo4096_ip = [
                                            "8.0.0.{}/32"
                                            .format(start_switchid + asic_id) for asic_id in range(num_asics)]
                                    entry += "\tloopback4096_ip=\"" + str(lo4096_ip) + "\""

                                    if lo4096_ipv6 is None:
                                        lo4096_ipv6 = [
                                            "2603:10e2:400::{}/128"
                                            .format(start_switchid + asic_id) for asic_id in range(num_asics)]
                                    entry += "\tloopback4096_ipv6=\"" + str(lo4096_ipv6) + "\""

                                    start_switchid += (num_asics *
                                                       num_cores_per_asic)

                        except AttributeError:
                            print("\t\t" + host + " switch_type not found")

                        try:  # get slot_num
                            slot_num = dev.get("slot_num")
                            if slot_num is not None:
                                entry += "\tslot_num=" + str(slot_num)
                        except AttributeError:
                            print("\t\t" + host + " slot_num not found")

                        try:  # get os
                            os = dev.get("os")
                            if os is not None:
                                entry += "\tos=" + str(os)
                        except AttributeError:
                            print("\t\t" + host + " os not found")

                        try:  # get model
                            model = dev.get("model")
                            if model is not None:
                                entry += "\tmodel=" + str(model)
                        except AttributeError:
                            print("\t\t" + host + " model not found")

                        try:  # get base_mac
                            base_mac = dev.get("base_mac")
                            if base_mac is not None:
                                entry += "\tbase_mac=" + str(base_mac)
                        except AttributeError:
                            print("\t\t" + host + " base_mac not found")

                        try:  # get serial
                            serial = dev.get("serial")
                            if serial is not None:
                                entry += "\tserial=" + str(serial)
                        except AttributeError:
                            print("\t\t" + host + " serial not found")

                        try:  # get asic_type
                            asic_type = dev.get("asic_type")
                            if asic_type is not None:
                                entry += "\tasic_type=" + str(asic_type)
                        except AttributeError:
                            print("\t\t" + host + " asic_type not found")

                    toWrite.write(entry + "\n")
                toWrite.write("\n")

            # vars section
            if "vars" in value:
                toWrite.write("[" + key + ":vars]\n")
                for key2, val2 in value.get("vars").items():
                    if isinstance(val2, list) or isinstance(val2, dict):
                        toWrite.write(key2 + "=[" + ', '.join(val2) + "]\n")
                    else:
                        toWrite.write(key2 + "=" + val2 + "\n")
                toWrite.write("\n")


def makeLabYAML(data, devices, testbed, outfile):
    """
    Generates /lab file in YAML format based on parsed dictionaries from testbed file.

    Args:
        data: reads from devices-groups, this helps separate the function into 3 components; sonic, fanout, ptf
        devices: reads from devices
        testbed: reads from testbed (to accomodate for PTF container(s))
        outfile: writes to lab in YAML file format

    """
    deviceGroup = data
    result = dict()
    sonicDict = dict()
    fanoutDict = dict()
    ptfDict = dict()
    dutDict = dict()
    varsDict = dict()
    start_switchid = 0
    ptfGroup = next((key for key in deviceGroup if key.startswith('ptf')), None)

    if "sonic" in deviceGroup['lab']['children']:
        for group in deviceGroup['sonic']['children']:
            sonicDict[group] = {'vars': {'iface_speed': int(deviceGroup[group].get(
                "vars").get("iface_speed"))}, 'hosts': {}}
            for dut in deviceGroup[group]['host']:
                if dut in devices:
                    dut_data = dict()
                    # Attributes under 'ansible' key
                    ansible_attrs = ["ansible_host", "ansible_hostv6", "ansible_ssh_user", "ansible_ssh_pass"]
                    for attr in ansible_attrs:
                        try:
                            value = devices[dut].get("ansible", {}).get(attr)
                            if value is not None:
                                if attr in ["ansible_host", "ansible_hostv6"]:
                                    value = value.split("/")[0]
                                dut_data[attr] = value
                        except AttributeError:
                            print("\t\t" + dut + ": {} not found".format(attr))

                    # Direct attributes
                    direct_attrs = [
                        "hwsku", "card_type", "type", "num_fabric_asics", "num_asics",
                        "frontend_asics", "asics_host_ip", "asics_host_ipv6", "switch_type",
                        "slot_num", "os", "model", "base_mac", "serial", "asic_type"
                    ]
                    for attr in direct_attrs:
                        try:
                            value = devices[dut].get(attr, None)
                            if (value is not None) and (value != 'None'):
                                if attr == "num_fabric_asics" or attr == "num_asics":
                                    value = int(value)
                                elif attr == "frontend_asics":
                                    value = ast.literal_eval(value)
                                dut_data[attr] = value
                        except AttributeError:
                            print("\t\t" + dut + ": {} not found".format(attr))

                    # Retrieve values from dut_data for subsequent logic
                    card_type = dut_data.get('card_type', None)
                    num_asics = dut_data.get('num_asics', 1)
                    switch_type = dut_data.get('switch_type', None)

                    if card_type and card_type != 'supervisor':
                        dut_data['start_switchid'] = start_switchid
                        start_switchid += num_asics

                    if switch_type == 'fabric' and card_type == 'supervisor':
                        switchids = devices[dut].get("switchids")
                        if switchids is not None:
                            dut_data['switchids'] = switchids

                    # VOQ specific fields
                    if switch_type == 'voq' and card_type != 'supervisor':
                        if num_asics is None:
                            num_asics = 1
                        # num_asics is already int from generic retrieval

                        # Consolidate VOQ attribute retrieval
                        voq_attrs = [
                            "switchids", "voq_inband_ip", "voq_inband_ipv6",
                            "voq_inband_intf", "voq_inband_type", "max_cores", "num_cores_per_asic"
                        ]
                        for attr in voq_attrs:
                            value = devices[dut].get(attr)
                            if attr == "max_cores":
                                if value is None:
                                    dut_data[attr] = 48
                                else:
                                    dut_data[attr] = int(value)
                            else:
                                if value is not None:
                                    dut_data[attr] = value

                        # Handle default values for switchids, loopback4096_ip, loopback4096_ipv6
                        current_switchids = dut_data.get('switchids')
                        current_loopback4096_ip = dut_data.get('loopback4096_ip')
                        current_loopback4096_ipv6 = dut_data.get('loopback4096_ipv6')
                        current_num_cores_per_asic = dut_data.get('num_cores_per_asic', 1)

                        if current_switchids is None:
                            dut_data['switchids'] = [
                                start_switchid + (asic_id * current_num_cores_per_asic) for asic_id in range(num_asics)]

                        if current_loopback4096_ip is None:
                            dut_data['loopback4096_ip'] = [
                                "8.0.0.{}/32".format(start_switchid + asic_id) for asic_id in range(num_asics)]

                        if current_loopback4096_ipv6 is None:
                            dut_data['loopback4096_ipv6'] = [
                                "2603:10e2:400::{}/128".format(start_switchid + asic_id) for asic_id in range(num_asics)
                            ]

                        start_switchid += (num_asics * current_num_cores_per_asic)

                    dutDict.update({dut: dut_data})
                    sonicDict[group]['hosts'].update(dutDict)

    if "fanout" in deviceGroup['lab']['children']:
        for fanout in deviceGroup['fanout']['host']:
            if fanout in devices:
                fanout_data = dict()
                # Attributes under 'ansible' key
                ansible_attrs = ["ansible_host", "ansible_ssh_user", "ansible_ssh_pass"]
                for attr in ansible_attrs:
                    try:
                        value = devices[fanout].get("ansible", {}).get(attr)
                        if value is not None:
                            if attr == "ansible_host":
                                value = value.split("/")[0]
                            fanout_data[attr] = value
                    except AttributeError:
                        print("\t\t" + fanout + ": {} not found".format(attr))

                # Direct attributes
                try:
                    hwsku = devices[fanout].get("hwsku")
                    if hwsku is not None:
                        fanout_data['hwsku'] = hwsku
                except AttributeError:
                    print("\t\t" + fanout + ": hwsku not found")

                fanout_data['start_switchid'] = start_switchid
                fanoutDict.update({fanout: fanout_data})
                start_switchid += 1
    if ptfGroup:
        for ptfhost in deviceGroup[ptfGroup]['host']:
            if ptfhost in devices:
                ptf_data = dict()
                ansible_attrs = ["ansible_host", "ansible_hostv6", "ansible_ssh_user", "ansible_ssh_pass"]
                for attr in ansible_attrs:
                    try:
                        value = devices[ptfhost].get("ansible", {}).get(attr)
                        if value is not None:
                            if attr in ["ansible_host", "ansible_hostv6"]:
                                value = value.split("/")[0]
                            ptf_data[attr] = value
                    except AttributeError:
                        print("\t\t" + ptfhost + ": {} not found".format(attr))
                ptfDict.update({ptfhost: ptf_data})

    if 'vars' in deviceGroup['lab']:
        for field in deviceGroup['lab']['vars']:
            if field == 'mgmt_subnet_mask_length':
                varsDict[field] = int(deviceGroup['lab']['vars'][field])
            elif field == 'forced_mgmt_routes':
                varsDict[field] = yaml.safe_load(deviceGroup['lab']['vars'][field])
            else:
                varsDict[field] = deviceGroup['lab']['vars'][field]

    result.update({'all':
                   {'children':
                    {'lab':
                     {'vars': varsDict,
                      'children':
                      {'sonic': {'children': sonicDict},
                       'fanout': {'hosts': fanoutDict}
                       }
                      },
                     ptfGroup: {'hosts': ptfDict},
                     }
                    }
                   })

    with open(outfile, "w") as toWrite:
        yaml.dump(result, stream=toWrite, default_flow_style=False)


"""
makeVeos(data, veos, devices, outfile)
@:parameter data - reads from either veos-groups, this helps separate the function into 3 components;
                   children, host, vars
@:parameter veos - reads from either veos
@:parameter devices - reads from devices
@:parameter outfile - writes to veos
"""


def makeVeos(data, veos, devices, outfile):
    group = data
    with open(outfile, "w") as toWrite:
        for key, value in group.items():
            # children section
            if "children" in value:
                toWrite.write("[" + key + ":children]\n")
                for child in value.get("children"):
                    toWrite.write(child + "\n")
                toWrite.write("\n")

            # host section
            if "host" in value:
                toWrite.write("[" + key + "]\n")
                for host in value.get("host"):
                    entry = host

                    try:
                        dev = devices.get(host.lower())
                        ansible_host = dev.get("ansible").get("ansible_host")
                        entry += "\tansible_host=" + ansible_host.split("/")[0]
                        if dev.get("device_type") == "DevSonic":
                            entry += "\ttype=" + dev.get("type")
                            entry += "\thwsku=" + dev.get("hwsku")
                            entry += "\tcard_type=" + dev.get("card_type")
                            entry += "\tmodel=" + dev.get("model")
                            entry += "\tserial=" + dev.get("serial")
                            entry += "\tbase_mac=" + dev.get("base_mac")
                    except Exception:
                        try:
                            ansible_host = veos.get(key).get(
                                host).get("ansible_host")
                            entry += "\tansible_host=" + \
                                ansible_host.split("/")[0]
                        except Exception:
                            print("\t\t" + host + ": ansible_host not found")
                    toWrite.write(entry + "\n")

                toWrite.write("\n")

            # var section
            if "vars" in value:
                toWrite.write("[" + key + ":vars]\n")
                for key2, val2 in value.get("vars").items():
                    if isinstance(val2, list) or isinstance(val2, dict):
                        toWrite.write(key2 + "=[" + ', '.join(val2) + "]\n")
                    else:
                        toWrite.write(key2 + "=" + val2 + "\n")
                toWrite.write("\n")


def makeVeosYAML(data, veos, devices, outfile):
    """
    Generates /veos file in YAML format based on parsed dictionaries from testbed file.

    Args:
        data: reads from either veos-groups, this helps separate the function into 3 components; vm_host, eos, servers
        veos: reads from either veos
        devices: reads from devices
        outfile: writes to veos in YAML file format

    """
    group = data
    result = dict()
    vmDict = dict()
    eosDict = dict()
    serversDict = dict()

    if 'vm_host' in group:
        for vm_host in group['vm_host']['children']:
            vmDict.update({vm_host: None})
            server = group[vm_host]['host'][0]
            result.update({vm_host:
                           {'hosts':
                            {server: {'ansible_host': devices[server.lower()].get(
                                "ansible").get("ansible_host").split("/")[0]}}
                            }
                           })
    if 'eos' in group:
        for eos in group['eos']['children']:
            eosDict.update({eos: None})
            result.update({eos: {'hosts': veos[eos]}})
    if 'servers' in group:
        serversDict.update(
            {'vars': group['servers'].get("vars"), 'children': {}})
        for server in group['servers']['children']:
            serversDict['children'].update({server: None})
            result.update({server: {'children': {group[server]['children'][0]: None,
                                                 group[server]['children'][1]: None},
                                    'vars': group[server]['vars']
                                    }
                           })
    result.update({'all':
                   {'children':
                    {'vm_host': {'children': vmDict},
                     'eos': {'children': eosDict},
                     'servers': serversDict
                     }
                    }
                   })

    with open(outfile, "w") as toWrite:
        yaml.dump(result, stream=toWrite, default_flow_style=False)


"""
makeHost_var(data)
@:parameter data - reads from host_vars dictionary
Creates host variable files for each device
"""


def makeHostVar(data):
    host_vars = data
    for key, value in host_vars.items():  # iterate through all devices in host_vars dictionary
        # create (or overwrite) a file named <device>.yml
        with open(args.basedir + "host_vars/" + key + ".yml", "w") as toWrite:
            for attribute, attribute_data in value.items():  # for each element in device's dictionary
                # write the attribute and the attribute value to <device>.yml
                toWrite.write(str(attribute) + ": " +
                              str(attribute_data) + "\n")


"""
updateDockerRegistry
@:parameter outfile - the file to write to
hard codes the docker registry to search locally rather than externally
"""


def updateDockerRegistry(docker_registry, outfile):
    if not docker_registry.get("docker_registry_host"):
        print("\t\tREGISTRY FIELD BLANK - SKIPPING THIS STEP")
    else:
        with open(outfile, "w") as toWrite:
            toWrite.write("docker_registry_host: " +
                          docker_registry.get("docker_registry_host"))
            toWrite.write("\n\n")


"""
validatePduLinks(data)
@:parameter data - the pdu_links dictionary
Checks pdu_links before sonic_lab_pdu_links.csv is written. An outlet is one link or a list
of links, and every link must have EndDevice and EndPort. A PDU with no value or no
interfaces is allowed (it is skipped).
Returns a list of error messages; the list is empty when pdu_links is valid.
"""


def validatePduLinks(data):
    errors = []
    for startDevice, item in data.items():
        if item is None:
            continue
        if not isinstance(item, dict):
            errors.append("pdu_links.%s: must be a mapping with an 'interfaces' key" % startDevice)
            continue
        interfacesDetails = item.get("interfaces")
        if not interfacesDetails:
            continue
        if not isinstance(interfacesDetails, dict):
            errors.append("pdu_links.%s.interfaces: must be a mapping of outlet to EndDevice/EndPort" % startDevice)
            continue

        for startPort, element in interfacesDetails.items():
            links = element if isinstance(element, list) else [element]
            if not links:
                errors.append("pdu_links.%s.interfaces.%s: missing EndDevice, EndPort" % (startDevice, startPort))
            for link in links:
                if not isinstance(link, dict):
                    errors.append("pdu_links.%s.interfaces.%s: missing EndDevice, EndPort" % (startDevice, startPort))
                    continue
                missing = [key for key in ("EndDevice", "EndPort") if not link.get(key)]
                if missing:
                    errors.append("pdu_links.%s.interfaces.%s: missing %s" % (
                        startDevice, startPort, ", ".join(missing)))
    return errors


"""
makeSonicLabPduLinks(data, outfile)
@:parameter data - reads from pdu_links dictionary
@:parameter outfile - the file to write to
generates /files/sonic_lab_pdu_links.csv by pulling EndDevice, EndPort, EndFeed
an outlet with a list of links gets one row per link
error handling: skips PDUs that declare no interfaces, writes a missing EndFeed as an empty field.
If validatePduLinks finds errors, prints them and exits before outfile is opened.
"""


def makeSonicLabPduLinks(data, outfile):
    csv_columns = "StartDevice,StartPort,EndDevice,EndPort,EndFeed"

    errors = validatePduLinks(data)
    if errors:
        for error in errors:
            print("ERROR: " + error)
        sys.exit("pdu_links is not valid, %s was not modified" % outfile)

    try:
        with open(outfile, "w") as f:
            f.write(csv_columns + "\n")
            for startDevice, item in data.items():
                interfacesDetails = (item or {}).get("interfaces")
                if not interfacesDetails:
                    continue

                for startPort, element in interfacesDetails.items():
                    # an outlet can power more than one device, e.g. a switch and its BMC
                    links = element if isinstance(element, list) else [element]
                    for link in links:
                        endDevice = link["EndDevice"]
                        endPort = link["EndPort"]
                        endFeed = link.get("EndFeed")

                        # EndFeed is optional
                        if not endFeed:
                            endFeed = ""

                        row = str(startDevice) + "," + str(startPort) + "," + \
                            str(endDevice) + "," + str(endPort) + "," + str(endFeed)
                        f.write(row + "\n")
    except IOError:
        print("I/O error: issue creating sonic_lab_pdu_links.csv")


"""
formatLabYmlValue(value)
@:parameter value - a single lab_config value
Renders one value as YAML (flow style for lists and dicts) to be written after
"key: " in group_vars/lab/lab.yml. The value stays on one line unless it is a
string that contains a newline. Quotes are added only where YAML needs them, so
the value is read back unchanged.
Raises yaml.representer.RepresenterError for types YAML cannot represent.
"""


def formatLabYmlValue(value):
    out = yaml.safe_dump(value, default_flow_style=True, width=float("inf")).strip()
    # safe_dump closes a plain top-level scalar with a "..." document end marker
    if out.endswith("\n..."):
        out = out[:-4].rstrip()
    return out


"""
makeLabYml(data, outfile)
@:parameter data - the dictionary to look through (lab_config dictionary)
@:parameter outfile - the file to write to
Updates lab-wide (testlab group) variables in /group_vars/lab/lab.yml IN PLACE.
Only the keys present in lab_config are updated; all other keys, comments, and
formatting in the existing file are preserved. Keys not already present are
appended at the end. If the file does not exist, it is created with the keys.
Before writing, the new content is parsed; if it is not valid YAML, ValueError
is raised and the file is left untouched.
"""


def makeLabYml(data, outfile):
    lab_config = data
    if not lab_config:
        return

    # Read the existing file so we can preserve comments and untouched keys
    try:
        with open(outfile, "r") as f:
            lines = f.readlines()
    except IOError:
        lines = []

    remaining = dict(lab_config)
    updated_lines = []
    dropping_old_value = False
    for line in lines:
        stripped = line.strip()

        if dropping_old_value:
            if line[:1] in (" ", "\t") or stripped.startswith("-"):
                continue
            dropping_old_value = False

        matched_key = None

        if line[:1] not in (" ", "\t"):
            for key in remaining:
                if stripped.startswith(key + ":"):
                    matched_key = key
                    break
        if matched_key is not None:
            updated_lines.append(
                matched_key + ": " +
                formatLabYmlValue(remaining[matched_key]) + "\n")
            del remaining[matched_key]
            dropping_old_value = True
        else:
            updated_lines.append(line)

    # Append any requested keys that were not already present in the file
    if remaining and updated_lines and not updated_lines[-1].endswith("\n"):
        updated_lines[-1] += "\n"
    for key, value in remaining.items():
        updated_lines.append(key + ": " + formatLabYmlValue(value) + "\n")

    # The line-based edit above does not understand all of YAML, so make sure the
    # result still parses before overwriting the file.
    try:
        yaml.safe_load("".join(updated_lines))
    except yaml.YAMLError as e:
        raise ValueError("Updating %s would produce invalid YAML, file was not modified: %s" % (outfile, e))

    with open(outfile, "w") as toWrite:
        toWrite.writelines(updated_lines)


def main():
    print("PROCESS STARTED")
    ##############################################################
    print("BACKUP PROCESS STARTED")  # Backup data
    for file in backupList:
        try:
            copyfile(args.basedir + file, args.backupdir +
                     "/" + timestamp + "/" + file)
        except IOError:  # filenotfound
            print("Error: could not back up " + args.basedir + file)

    host_var_files = os.listdir(args.basedir + "host_vars")
    for file_name in host_var_files:
        copyfile(args.basedir + "host_vars/" + file_name,
                 args.backupdir + "/" + timestamp + "/host_vars/" + file_name)

    print("BACKUP PROCESS COMPLETED")

    ##############################################################
    # Load Data
    print("LOADING PROCESS STARTED")
    print("LOADING: " + args.i)
    doc = yaml.safe_load(open(args.i, 'r'))
    # dictionary contains information about devices
    devices = dict()
    generateDictionary(doc, devices, "devices")             # load devices
    # dictionary contains information about veos
    veos = dict()
    generateDictionary(doc, veos, "veos")                   # load veos
    # dictionary contains information about testbed (ptf)
    testbed = dict()
    generateDictionary(doc, testbed, "testbed")             # load testbed
    # dictionary contains information about toplogy
    topology = dict()
    generateDictionary(doc, topology, "topology")           # load topology
    # dictionary contains information about host_vars
    host_vars = dict()
    generateDictionary(doc, host_vars, "host_vars")         # load host_vars
    # dictionary contains information about veos_groups
    veos_groups = dict()
    generateDictionary(doc, veos_groups, "veos_groups")     # load veos_groups
    # dictionary contains information about device_groups
    device_groups = dict()
    # load device_groups
    generateDictionary(doc, device_groups, "device_groups")
    # dictionary contains information about docker_registry
    docker_registry = dict()
    # load docker_registry
    generateDictionary(doc, docker_registry, "docker_registry")
    # dictionary contains information about pdu_links (optional)
    # a bare "pdu_links:" key loads as None, so treat it as empty
    pdu_links = dict(doc.get("pdu_links") or {})
    # dictionary contains lab-wide group variables (optional)
    lab_config = dict(doc.get("lab_config") or {})
    print("LOADING PROCESS COMPLETED")

    ##############################################################
    # Generate files
    print("GENERATING FILES FROM CONFIG FILE")
    print("\tCREATING SONIC LAB LINKS: " + args.basedir + labLinks_file)
    # Generate sonic_lab_links.csv (TOPOLOGY)
    makeSonicLabLinks(topology, args.basedir + labLinks_file)
    print("\tCREATING SONIC LAB DEVICES: " + args.basedir + devices_file)
    # Generate sonic_lab_devices.csv (DEVICES)
    makeSonicLabDevices(devices, args.basedir + devices_file)
    print("\tCREATING SONIC LAB CONSOLE LINKS: " + args.basedir + console_links_file)
    # Generate sonic_lab_console_links.csv (DEVICES)
    makeSonicLabConsoleLinks(devices, args.basedir + console_links_file)
    if pdu_links:
        print("\tCREATING SONIC LAB PDU LINKS: " + args.basedir + labPduLinks_file)
        # Generate sonic_lab_pdu_links.csv (PDU_LINKS)
        makeSonicLabPduLinks(pdu_links, args.basedir + labPduLinks_file)
    print("\tCREATING TEST BED: " + args.basedir + testbed_file)
    # Generate testbed.yaml (TESTBED)
    makeTestbed(testbed, args.basedir + testbed_file)
    print("\tCREATING VM_HOST/CREDS: " + args.basedir + vmHostCreds_file)
    # Generate vm_host\creds.yml (CREDS)
    makeVMHostCreds(veos, args.basedir + vmHostCreds_file)
    print("\tCREATING EOS/CREDS: " + args.basedir + eosCred_file)
    # Generate eos\creds.yml (CREDS)
    makeEOSCreds(veos, args.basedir + eosCred_file)
    print("\tCREATING FANOUT/SECRETS: " + args.basedir + fanoutSecrets_file)
    # Generate fanout\secrets.yml (SECRETS)
    makeFanoutSecrets(devices, args.basedir + fanoutSecrets_file)
    print("\tCREATING LAB SECRETS: " + args.basedir + labSecrets_file)
    # Generate lab\secrets.yml (SECRETS)
    makeLabSecrets(devices, args.basedir + labSecrets_file)
    if lab_config:
        print("\tCREATING LAB VARS: " + args.basedir + labYml_file)
        # Generate lab\lab.yml (LAB GROUP VARS)
        makeLabYml(lab_config, args.basedir + labYml_file)
    print("\tCREATING MAIN.YML: " + args.basedir + main_file)
    makeMain(veos, args.basedir + main_file)  # Generate main.yml (MAIN)
    print("\tCREATING LAB FILE: " + args.basedir + lab_file)
    if args.yaml:
        # Generate lab in YAML file format (LAB)
        makeLabYAML(device_groups, devices, testbed, args.basedir + lab_file)
    else:
        makeLab(device_groups, devices, testbed, args.basedir +
                lab_file)  # Generate lab in INI file format (LAB)
    print("\tCREATING VEOS FILE: " + args.basedir + veos_file)
    if args.yaml:
        # Generate veos in YAML file format(VEOS)
        makeVeosYAML(veos_groups, veos, devices, args.basedir + veos_file)
    else:
        # Generate veos in INI file format(VEOS)
        makeVeos(veos_groups, veos, devices, args.basedir + veos_file)
    print("\tCREATING HOST VARS FILE(S): one or more files generated")
    makeHostVar(host_vars)  # Generate host_vars (HOST_VARS)
    print("UPDATING FILES FROM CONFIG FILE")
    print("\tUPDATING DOCKER REGISTRY")
    updateDockerRegistry(docker_registry, args.basedir + dockerRegistry_file)
    print("PROCESS COMPLETED")


if __name__ == '__main__':
    main()
