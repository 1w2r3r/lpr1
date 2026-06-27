#!/usr/bin/env python3

import socket
import threading
import sys

HOST, PORT = "0.0.0.0", 9000

def udp_server():
    with socket.socket(socket.AF_INET, type=socket.SOCK_DGRAM) as s:
        s.bind((HOST, PORT))
        print("[+] udp server started", HOST, PORT)
        while True:
            data, addr = s.recvfrom(10240)
            echo_udp(data, addr)


def tcp_server():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, PORT))
        s.listen()
        print("[+] tcp server started", HOST, PORT)
        while True:
            conn, addr = s.accept()
            print("connected by: ", addr)
            x = threading.Thread(target=echo_tcp, args=(conn, addr))
            x.start()


def echo_udp(data, addr):
    print("[udp] ", addr, "\n", data.decode('utf8'))


def echo_tcp(conn, addr):
    # print('Connected by', addr)
    while True:
        try:
            data = conn.recv(204800)
            if data:
                print("[tcp] ", addr, "\n", data.decode("utf8"))
        except Exception as e:
            print("tcp recv exception: ", e)
            return

if __name__ == "__main__":
    try:
        port = int(sys.argv[1])
        if port > 0:
            print("port:", port)
            PORT = port
    except Exception as e:
        pass

    t1 = threading.Thread(target=tcp_server)
    t1.start()
    t2 = threading.Thread(target=udp_server)
    t2.start()
    t1.join()
    t2.join()
