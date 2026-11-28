import mummy, std/nativesockets, std/os, std/strutils

when defined(windows):
  import winlean
elif defined(posix):
  import posix

const
  port = Port(8081)
  # Request bodies longer than the request header block, all sent in the same
  # write as the headers, so the receive buffer is shifted down over itself
  # when the parsed header block is removed.
  contentLengthSizes = [1, 63, 200, 400, 5_000, 200_000]
  chunkedSizes = [400, 5_000, 200_000]
  chunkSize = 200

proc pattern(length: int): string =
  let unit = "0123456789"
  result = newStringOfCap(length)
  while result.len < length:
    result.add(unit)
  result.setLen(length)

proc noLeadingZerosHex(length: int): string =
  ## strictParseHex rejects chunk lengths with leading zeros.
  result = toHex(length).strip(leading = true, chars = {'0'})
  if result.len == 0:
    result = "0"

proc handler(request: Request) {.gcsafe.} =
  # The path carries the expected body length, so a corrupted body is caught
  # rather than answered with a 200.
  var expected = request.body.len
  try:
    expected = parseInt(request.path[1 ..^ 1])
  except ValueError:
    discard

  if request.body == pattern(expected):
    request.respond(200, body = "ok")
  else:
    request.respond(500, body = "unexpected body of " & $request.body.len &
      " bytes, expected " & $expected)

let server = newServer(handler)

var requesterThread: Thread[void]

proc requesterProc() =
  server.waitUntilReady()

  proc openTcpSocket(): SocketHandle =
    result = createNativeSocket(
      Domain.AF_INET,
      SockType.SOCK_STREAM,
      Protocol.IPPROTO_TCP,
      false
    )
    if result == osInvalidSocket:
      raiseOSError(osLastError())

    let ai = getAddrInfo(
      "localhost",
      port,
      Domain.AF_INET,
      SockType.SOCK_STREAM,
      Protocol.IPPROTO_TCP,
    )
    try:
      if result.connect(ai.ai_addr, ai.ai_addrlen.SockLen) < 0:
        raiseOSError(osLastError())
    finally:
      freeAddrInfo(ai)

  proc postOnce(request: string): string =
    let socket = openTcpSocket()

    if socket.send(request.cstring, request.len.cint, 0) < 0:
      raiseOSError(osLastError())

    var recvBuf = newString(4_096)
    while true:
      let bytesReceived = socket.recv(recvBuf[0].addr, recvBuf.len.cint, 0)
      if bytesReceived <= 0:
        break
      result.add(recvBuf[0 ..< bytesReceived])

    socket.close()

  block:
    for size in contentLengthSizes:
      let body = pattern(size)
      let request = "POST /" & $size & " HTTP/1.1\r\n" &
        "Host: localhost\r\n" &
        "Content-Length: " & $size & "\r\n" &
        "Connection: close\r\n\r\n" &
        body

      let response = postOnce(request)
      doAssert response.startsWith("HTTP/1.1 200"), response.splitLines()[0]
      echo "  content-length body of ", size, " bytes: ok"

  block:
    for size in chunkedSizes:
      let body = pattern(size)
      var request = "POST /" & $size & " HTTP/1.1\r\n" &
        "Host: localhost\r\n" &
        "Transfer-Encoding: chunked\r\n" &
        "Connection: close\r\n\r\n"

      var offset = 0
      while offset < size:
        let length = min(chunkSize, size - offset)
        request.add(noLeadingZerosHex(length))
        request.add("\r\n")
        request.add(body[offset ..< offset + length])
        request.add("\r\n")
        offset += length

      request.add("0\r\n\r\n")

      let response = postOnce(request)
      doAssert response.startsWith("HTTP/1.1 200"), response.splitLines()[0]
      echo "  chunked body of ", size, " bytes: ok"

  echo "Done, shut down the server"
  server.close()

createThread(requesterThread, requesterProc)

# Start the server
server.serve(port)
