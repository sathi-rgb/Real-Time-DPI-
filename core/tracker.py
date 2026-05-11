from core.flow import FiveTuple, Flow


class FlowTracker:

    def __init__(self):

        self.flows = {}

    def process_packet(self, parsed_packet, raw_packet):

        five_tuple = FiveTuple(
            parsed_packet.src_ip,
            parsed_packet.dst_ip,
            parsed_packet.src_port,
            parsed_packet.dst_port,
            parsed_packet.protocol
        )

        # Create flow if not exists
        if five_tuple not in self.flows:

            self.flows[five_tuple] = Flow(five_tuple)

        # Update flow
        flow = self.flows[five_tuple]

        flow.add_packet(raw_packet)

        return flow