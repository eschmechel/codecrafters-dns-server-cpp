# DNS Forwarder in C++

A small DNS server that parses packets by hand and forwards queries to another resolver over UDP. I built it for the CodeCrafters DNS challenge to get deeper into networking and systems programming.

## What it does

- Parses the DNS header and question section from raw bytes, including compressed names
- Splits a query with several questions into one packet per question, since it forwards them one at a time
- Copies the resolver's answers into a single reply

Without a resolver it runs in test mode and answers every question with `8.8.8.8`.

## Why C++

I wanted to build something in C++ that wasn't a game or a graphics demo. DNS makes you think about buffers, sockets and what each bit in a packet means.

## What I learned

- How a DNS packet is laid out on the wire
- How name compression works, and why following pointers needs a jump limit
- Working with UDP sockets in C++

## Build and run

You need CMake and a compiler with C++23 support.

```bash
cmake -B build -S .
cmake --build build
./build/dns-server --resolver 1.1.1.1:53
```

It listens on UDP port 2053. To try it from another terminal:

```bash
dig @127.0.0.1 -p 2053 example.com
```

All the code is in `src/main.cpp`.

## Limitations

This is a learning project, so don't point your machine's DNS at it.

- It doesn't resolve names itself or cache anything. The resolver does that work.
- UDP only, with 512-byte packets
- Handles one query at a time, with no timeout if the resolver doesn't answer
- Every reply carries response code 4 (not implemented), even when the answer is right
- The answer count is set to the number of questions, so a name with several records comes back with the wrong count
