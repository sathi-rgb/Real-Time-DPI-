class PacketInfo:

    def __init__(
        self,
        src_ip="",
        dst_ip="",
        src_port=0,
        dst_port=0,
        protocol=""
    ):

        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol

    def __str__(self):

        return (
            f"{self.src_ip}:{self.src_port} "
            f"-> "
            f"{self.dst_ip}:{self.dst_port} "
            f"[{self.protocol}]"
        )