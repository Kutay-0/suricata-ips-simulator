#!/bin/bash
# OPNsense VM: 3 ağ kartı (WAN-NAT, LAN, DMZ)
VM="OPNsense"
ISO="$HOME/Downloads/OPNsense-26.7-dvd-amd64.iso"
DISK="$HOME/VirtualBox VMs/$VM/$VM.vdi"

VBoxManage createvm --name "$VM" --ostype FreeBSD_64 --register
VBoxManage modifyvm "$VM" --memory 3072 --cpus 2

# Ağ kartları: Intel PRO/1000 (82540EM) -> Suricata inline modu (netmap) ile uyumlu
VBoxManage modifyvm "$VM" --nic1 nat    --nictype1 82540EM
VBoxManage modifyvm "$VM" --nic2 intnet --intnet2 lab-lan --nictype2 82540EM --nicpromisc2 allow-all
VBoxManage modifyvm "$VM" --nic3 intnet --intnet3 lab-dmz --nictype3 82540EM --nicpromisc3 allow-all

# 20 GB disk + kurulum ISO'su
VBoxManage createmedium disk --filename "$DISK" --size 20480
VBoxManage storagectl "$VM" --name SATA --add sata --controller IntelAhci
VBoxManage storageattach "$VM" --storagectl SATA --port 0 --device 0 --type hdd      --medium "$DISK"
VBoxManage storageattach "$VM" --storagectl SATA --port 1 --device 0 --type dvddrive --medium "$ISO"

VBoxManage startvm "$VM"


