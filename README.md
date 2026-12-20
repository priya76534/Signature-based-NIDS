# Signature-based-NIDS
Design and implementation of a signature based Network Intrusion Detection System (NIDS) using C++ and TCP/IP Socket programming 

Modern computer networks rely heavily on the TCP/IP protocol suite for data communication across local area networks (LANs) and the internet. While this interconnectedness enables seamless resource sharing, it also exposes host machines to unauthorized reconnaissance, packet flooding, and network intrusions. Traditional perimeter defenses such as basic packet-filtering firewalls operate on static access control lists (ACLs) and often fail to detect behavioral anomalies such as rapid port scanning or half-open TCP SYN floods.

A Network Intrusion Detection System (NIDS) bridges this security gap by passively monitoring live network packets traversing a Network Interface Card (NIC) in promiscuous mode. By dissecting raw packet headers across the Data Link, Network, and Transport layers using low-level C++ pointer casting and bit-masking, a NIDS compares live traffic patterns against known attack signatures and rate thresholds. When an anomaly occurs, it generates immediate alerts and logs forensic records into a relational database. This project implements a high-performance, Windows-compatible, multithreaded NIDS using C++ (C++17), Winsock2, Npcap SDK, and MySQL.

## Hardware requirements
•	Processor: Intel Core i5 (8th Gen+) / AMD Ryzen 5 or equivalent
•	RAM: 8 GB minimum
•	Storage: 2 GB free disk space for C++ compiler, SDKs, MySQL database, and logs
•	Network Interface: Ethernet LAN card or Wi-Fi adapter supporting Npcap promiscuous mode

## Software requirements
•	Operating System: Microsoft Windows 10 / Windows 11 (64-bit)
•	Programming Language: C++ (ISO C++17 Standard)
•	Compiler & IDE: Microsoft Visual Studio 2022 (MSVC) or MinGW-w64 (GCC) with VS Code / Qt Creator
•	Networking & Packet Libraries: Windows Sockets 2 (Winsock2.h / ws2_32.lib) & Npcap SDK (pcap.h / wpcap.lib)
•	Front-End GUI: C++ Win32 API / Qt Framework (or Visual C++ GUI)
•	Database Server: MySQL Community Server 8.0 & MySQL Connector/C++
•	Testing Tools: Nmap Security Scanner, Windows Command Prompt (ping)
