# core/interfaces.py

from scapy.all import get_if_list

def show_interfaces():

    print("\nAvailable Interfaces:\n")

    for i, iface in enumerate(get_if_list()):
        print(f"{i}. {iface}")