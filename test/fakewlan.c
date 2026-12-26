#include <windows.h>
#include <wlanapi.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static int n; static const char*mode(){const char*m=getenv("FAKE");return m?m:"normal";}
static const BYTE rsn[]={48,20,1,0,0,0x0f,0xac,4,1,0,0,0x0f,0xac,4,1,0,0,0x0f,0xac,2,0,0};
#define X __declspec(dllexport)
X DWORD WINAPI WlanOpenHandle(DWORD v,PVOID r,PDWORD nv,PHANDLE h){if(!strcmp(mode(),"service"))return 1062;*nv=2;*h=(HANDLE)0x55;return 0;}
X VOID WINAPI WlanFreeMemory(PVOID p){free(p);}
X DWORD WINAPI WlanEnumInterfaces(HANDLE h,PVOID r,PWLAN_INTERFACE_INFO_LIST*o){int c=strcmp(mode(),"none")?1:0;WLAN_INTERFACE_INFO_LIST*l=calloc(1,sizeof*l);l->dwNumberOfItems=c;l->InterfaceInfo[0].InterfaceGuid.Data1=0x1234;l->InterfaceInfo[0].isState=wlan_interface_state_connected;*o=l;return 0;}
X DWORD WINAPI WlanScan(HANDLE h,const GUID*g,const PDOT11_SSID s,const PWLAN_RAW_DATA d,PVOID r){if(g->Data1!=0x1234)return 87;n++;return 0;}
X DWORD WINAPI WlanQueryInterface(HANDLE h,const GUID*g,WLAN_INTF_OPCODE op,PVOID r,PDWORD sz,PVOID*o,PWLAN_OPCODE_VALUE_TYPE t){
 if(op==wlan_intf_opcode_radio_state){WLAN_RADIO_STATE*s=calloc(1,sizeof*s);s->dwNumberOfPhys=2;for(int i=0;i<2;i++){s->PhyRadioState[i].dwPhyIndex=i;s->PhyRadioState[i].dot11SoftwareRadioState=strcmp(mode(),"off")?1:2;s->PhyRadioState[i].dot11HardwareRadioState=1;}*o=s;*sz=sizeof*s;return 0;}
 if(op==wlan_intf_opcode_current_connection){WLAN_CONNECTION_ATTRIBUTES*c=calloc(1,sizeof*c);c->isState=wlan_interface_state_connected;c->wlanAssociationAttributes.dot11Ssid.uSSIDLength=4;memcpy(c->wlanAssociationAttributes.dot11Ssid.ucSSID,"Home",4);BYTE b[]={0xa4,0x2b,0xb0,0x11,0x22,0x33};memcpy(c->wlanAssociationAttributes.dot11Bssid,b,6);*o=c;*sz=sizeof*c;return 0;}
 return 87;}
struct A{const char*s;BYTE b[6];int khz,rssi,sec;long long age;};
X DWORD WINAPI WlanGetNetworkBssList(HANDLE h,const GUID*g,const PDOT11_SSID s,DOT11_BSS_TYPE bt,BOOL sec,PVOID r,PWLAN_BSS_LIST*o){
 if(!strcmp(mode(),"denied"))return 5;
 struct A a[]={{"Home",{0xa4,0x2b,0xb0,0x11,0x22,0x33},2437000,-55,1,1},{"<img src=x onerror=alert(1)>",{0xe8,0xde,0x27,1,2,3},5180000,-70,1,1},{"Caf\xe9",{0x24,0xa4,0x3c,1,2,3},2412000,-80,0,1},{"Gone",{0x24,0xa4,0x3c,9,2,3},2412000,-80,0,120},{"Home",{0x9c,0x5c,0x8e,0xaa,0xbb,0xcc},2462000,-38,0,1}};
 int c=n>2?5:4;DWORD sz=sizeof(WLAN_BSS_LIST)+c*sizeof(WLAN_BSS_ENTRY)+c*64;BYTE*m=calloc(1,sz);WLAN_BSS_LIST*l=(void*)m;l->dwTotalSize=sz;l->dwNumberOfItems=c;
 FILETIME ft;GetSystemTimeAsFileTime(&ft);ULONGLONG now=((ULONGLONG)ft.dwHighDateTime<<32)|ft.dwLowDateTime;
 for(int i=0;i<c;i++){WLAN_BSS_ENTRY*e=&l->wlanBssEntries[i];e->dot11Ssid.uSSIDLength=strlen(a[i].s);memcpy(e->dot11Ssid.ucSSID,a[i].s,strlen(a[i].s));memcpy(e->dot11Bssid,a[i].b,6);e->dot11BssType=dot11_BSS_type_infrastructure;e->lRssi=a[i].rssi;e->usBeaconPeriod=100;e->ullTimestamp=now/10-5000000;e->ullHostTimestamp=now-a[i].age*10000000;e->usCapabilityInformation=a[i].sec?0x11:1;e->ulChCenterFrequency=a[i].khz;
  if(a[i].sec){BYTE*p=(BYTE*)&l->wlanBssEntries[c]+i*64;memcpy(p,rsn,sizeof rsn);e->ulIeOffset=p-(BYTE*)e;e->ulIeSize=sizeof rsn;}}
 *o=l;return 0;}
