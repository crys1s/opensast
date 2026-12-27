def handle(receiver):
    return receiver.recv_pyobj()                                     # expect: SAST-DESER-002
