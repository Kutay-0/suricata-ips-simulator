#!/bin/bash
# Kali (LAN) ve Metasploitable2/DVWA (DMZ) VM'lerini oluşturur
set -e   # herhangi bir adım hata verirse dur
VMDIR="$HOME/VirtualBox VMs"
DL="$HOME/Downloads"

# ---------- KALI (saldırgan, lab-lan) ----------
echo ">> Kali arşivi açılıyor (birkaç dakika sürer)..."
7z x -o"$VMDIR" "$DL/kali-linux-2026.3-virtualbox-amd64.7z"
KALI_VBOX=$(find "$VMDIR" -name "kali-linux-2026.3*.vbox" | head -1)
VBoxManage registervm "$KALI_VBOX"
KALI_NAME=$(grep -oP '<Machine [^>]*name="\K[^"]+' "$KALI_VBOX")
VBoxManage modifyvm "$KALI_NAME" --name "Kali"
VBoxManage modifyvm "Kali" --memory 4096 --cpus 2
VBoxManage modifyvm "Kali" --nic1 intnet --intnet1 lab-lan --nictype1 82540EM

# ---------- METASPLOITABLE 2 / DVWA (hedef, lab-dmz) ----------
echo ">> Metasploitable arşivi açılıyor..."
unzip -o "$DL/metasploitable-linux-2.0.0.zip" -d "$VMDIR"
MS_VMDK=$(find "$VMDIR" -iname "Metasploitable.vmdk" | head -1)
VBoxManage createvm --name "Metasploitable2" --ostype Ubuntu --register
VBoxManage modifyvm "Metasploitable2" --memory 512 --cpus 1
VBoxManage modifyvm "Metasploitable2" --nic1 intnet --intnet1 lab-dmz --nictype1 82540EM
VBoxManage storagectl "Metasploitable2" --name IDE --add ide
VBoxManage storageattach "Metasploitable2" --storagectl IDE --port 0 --device 0 --type hdd --medium "$MS_VMDK"

echo ">> Bitti. Kayıtlı VM'ler:"
VBoxManage list vms
