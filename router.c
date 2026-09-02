#include "protocols.h"
#include "queue.h"
#include "lib.h"
#include "arpa/inet.h"
#include "string.h"

struct packet_in_queue
{
	char buf[MAX_PACKET_LEN];
	size_t len;
	int interface;
	uint32_t next_hop_ip;
};

struct arp_cache_entry
{
	uint32_t ip;
	uint8_t mac[6];
};

struct arp_cache_entry arp_cache[100];
int arp_cache_size = 0;
queue queue_of_packets;

uint8_t *arp_cache_search(uint32_t ip)
{
	for (int i = 0; i < arp_cache_size; i++)
		if (arp_cache[i].ip == ip)
			return arp_cache[i].mac;
	return NULL;
}

void arp_request(uint32_t target_ip, int interface)
{
	char buf[MAX_PACKET_LEN] = {0};
	struct ether_hdr *eth = (struct ether_hdr *)buf;
	struct arp_hdr *arp = (struct arp_hdr *)(buf + sizeof(struct ether_hdr));
	eth->ethr_type = htons(0x0806);
	arp->hw_type = htons(1);
	arp->proto_type = htons(0x0800);
	arp->hw_len = 6;
	arp->proto_len = 4;
	arp->opcode = htons(1);
	arp->sprotoa = inet_addr(get_interface_ip(interface));
	arp->tprotoa = target_ip;
	memset(eth->ethr_dhost, 0xff, 6);
	get_interface_mac(interface, eth->ethr_shost);
	get_interface_mac(interface, arp->shwa);
	memset(arp->thwa, 0, 6);
	send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), buf, interface);
}

void arp_reply(struct arp_hdr *request, struct ether_hdr *eth_req, int interface)
{
	char buf[MAX_PACKET_LEN] = {0};
	struct ether_hdr *eth = (struct ether_hdr *)buf;
	struct arp_hdr *arp = (struct arp_hdr *)(buf + sizeof(struct ether_hdr));
	eth->ethr_type = htons(0x0806);
	arp->hw_type = htons(1);
	arp->proto_type = htons(0x0800);
	arp->hw_len = 6;
	arp->proto_len = 4;
	arp->opcode = htons(2);
	arp->sprotoa = request->tprotoa;
	arp->tprotoa = request->sprotoa;
	memcpy(eth->ethr_dhost, eth_req->ethr_shost, 6);
	get_interface_mac(interface, eth->ethr_shost);
	get_interface_mac(interface, arp->shwa);
	memcpy(arp->thwa, request->shwa, 6);
	send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), buf, interface);
}


struct bucket
{
	uint32_t mask;
	int start;
	int end;
};

static struct bucket buckets[33];
static int num_buckets;

static int cmp_entries(const void *a, const void *b)
{
	const struct route_table_entry *x = a, *y = b;
	uint32_t mx = ntohl(x->mask), my = ntohl(y->mask);

	if (mx != my)
		return (mx > my) ? -1 : 1;

	uint32_t px = ntohl(x->prefix), py = ntohl(y->prefix);
	if (px != py)
		return (px < py) ? -1 : 1;
	return 0;
}

void build_route_index(struct route_table_entry *rtable, int rtable_size)
{
	qsort(rtable, rtable_size, sizeof(struct route_table_entry), cmp_entries);

	num_buckets = 0;
	int i = 0;
	while (i < rtable_size)
	{
		int j = i;
		while (j < rtable_size && rtable[j].mask == rtable[i].mask)
			j++;
		buckets[num_buckets].mask = rtable[i].mask;
		buckets[num_buckets].start = i;
		buckets[num_buckets].end = j;
		num_buckets++;
		i = j;
	}
}

struct route_table_entry *get_best_route(struct route_table_entry *rtable, uint32_t destination_ip)
{
	for (int b = 0; b < num_buckets; b++)
	{
		uint32_t target = ntohl(destination_ip & buckets[b].mask);

		int lo = buckets[b].start, hi = buckets[b].end - 1;
		while (lo <= hi)
		{
			int mid = lo + (hi - lo) / 2;
			uint32_t p = ntohl(rtable[mid].prefix);

			if (p == target)
				return &rtable[mid];
			if (p < target)
				lo = mid + 1;
			else
				hi = mid - 1;
		}
	}
	return NULL;
}

int main(int argc, char *argv[])
{
	char buf[MAX_PACKET_LEN];

	init(argv + 2, argc - 2);

	queue_of_packets = create_queue();

	struct route_table_entry *rtable = malloc(sizeof(struct route_table_entry) * 80000);
	int rtable_size = read_rtable(argv[1], rtable);
	build_route_index(rtable, rtable_size);

	while (1)
	{
		size_t len;
		size_t interface;
		interface = recv_from_any_link(buf, &len);
		DIE(interface < 0, "recv_from_any_links");

		struct ether_hdr *ether_header = (struct ether_hdr *)buf;
		if (ntohs(ether_header->ethr_type) == 0x0806)
		{
			struct arp_hdr *arp_header = (struct arp_hdr *)(buf + sizeof(struct ether_hdr));
			if (ntohs(arp_header->opcode) == 2)
			{
				if (!arp_cache_search(arp_header->sprotoa) && arp_cache_size < 100)
				{
					arp_cache[arp_cache_size].ip = arp_header->sprotoa;
					memcpy(arp_cache[arp_cache_size].mac, arp_header->shwa, 6);
					arp_cache_size++;
				}
				queue temp_queue = create_queue();
				while (!queue_empty(queue_of_packets))
				{
					struct packet_in_queue *packet = (struct packet_in_queue *)queue_deq(queue_of_packets);
					if (packet->next_hop_ip == arp_header->sprotoa)
					{
						struct ether_hdr *eth_packet = (struct ether_hdr *)packet->buf;
						memcpy(eth_packet->ethr_dhost, arp_header->shwa, 6);
						get_interface_mac(packet->interface, eth_packet->ethr_shost);
						send_to_link(packet->len, packet->buf, packet->interface);
						free(packet);
					}
					else
					{
						queue_enq(temp_queue, packet);
					}
				}
				free(queue_of_packets);
				queue_of_packets = temp_queue;
			}
			else if (ntohs(arp_header->opcode) == 1)
			{
				for (int i = 0; i < ROUTER_NUM_INTERFACES; i++)
				{
					if (arp_header->tprotoa == inet_addr(get_interface_ip(i)))
					{
						arp_reply(arp_header, ether_header, i);
						break;
					}
				}
			}
			continue;
		}
		if (ntohs(ether_header->ethr_type) != 0x0800)
			continue;
		struct ip_hdr *ip = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));
		uint16_t received_checksum = ip->checksum;
		ip->checksum = 0;
		if (htons(checksum((uint16_t *)ip, sizeof(struct ip_hdr))) != received_checksum)
			continue;
		ip->checksum = received_checksum;
		int is_router_dest = 0;
		for (int i = 0; i < ROUTER_NUM_INTERFACES; i++)
		{
			if (ip->dest_addr == inet_addr(get_interface_ip(i)))
			{
				is_router_dest = 1;
				break;
			}
		}
		if (is_router_dest && ip->proto == IPPROTO_ICMP)
		{
			struct icmp_hdr *icmp = (struct icmp_hdr *)(buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
			if (icmp->mtype == 8)
			{
				uint32_t aux = ip->source_addr;
				ip->source_addr = ip->dest_addr;
				ip->dest_addr = aux;
				ip->checksum = 0;
				ip->checksum = htons(checksum((uint16_t *)ip, sizeof(struct ip_hdr)));
				icmp->mtype = 0;
				icmp->check = 0;
				icmp->check = htons(checksum((uint16_t *)icmp, len - sizeof(struct ether_hdr) - sizeof(struct ip_hdr)));
				send_to_link(len, buf, interface);
			}
			continue;
		}
		if (ip->ttl <= 1)
		{
			char buf[MAX_PACKET_LEN] = {0};
			struct ether_hdr *ether_header = (struct ether_hdr *)buf;
			struct ip_hdr *ip_header = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));
			struct icmp_hdr *icmp_header = (struct icmp_hdr *)(buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
			memcpy(ether_header->ethr_dhost, ether_header->ethr_shost, 6);
			get_interface_mac(interface, ether_header->ethr_shost);
			ether_header->ethr_type = htons(0x0800);
			ip_header->tos = 0;
			ip_header->frag = 0;
			ip_header->ver = 4;
			ip_header->ihl = 5;
			ip_header->id = 4;
			ip_header->ttl = 64;
			ip_header->proto = IPPROTO_ICMP;
			ip_header->checksum = 0;
			ip_header->checksum = htons(checksum((uint16_t *)ip_header, sizeof(struct ip_hdr)));
			icmp_header->mtype = 11;
			icmp_header->mcode = 0;
			icmp_header->check = 0;
			size_t icmp_len = sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8;
			icmp_header->check = htons(checksum((uint16_t *)icmp_header, icmp_len));
			send_to_link(sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + icmp_len, buf, interface);
			continue;
		}
		ip->ttl--;
		ip->checksum = 0;
		ip->checksum = htons(checksum((uint16_t *)ip, sizeof(struct ip_hdr)));
		struct route_table_entry *best_route = get_best_route(rtable, ip->dest_addr);
		if (!best_route)
		{
			char buf[MAX_PACKET_LEN] = {0};
			struct ether_hdr *ether_header = (struct ether_hdr *)buf;
			struct ip_hdr *ip_header = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));
			struct icmp_hdr *icmp_header = (struct icmp_hdr *)(buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
			ether_header->ethr_type = htons(0x0800);
			ip_header->tos = 0;
			ip_header->frag = 0;
			ip_header->ver = 4;
			ip_header->ihl = 5;
			ip_header->id = 4;
			ip_header->ttl = 64;
			ip_header->proto = IPPROTO_ICMP;
			ip_header->checksum = 0;
			ip_header->checksum = htons(checksum((uint16_t *)ip_header, sizeof(struct ip_hdr)));
			icmp_header->mtype = 3;
			icmp_header->mcode = 0;
			icmp_header->check = 0;
			size_t icmp_len = sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8;
			icmp_header->check = htons(checksum((uint16_t *)icmp_header, icmp_len));
			send_to_link(sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + icmp_len, buf, interface);
			continue;
		}
		uint8_t *next_hop_mac = arp_cache_search(best_route->next_hop);
		if (!next_hop_mac)
		{
			arp_request(best_route->next_hop, best_route->interface);
			struct packet_in_queue *packet = malloc(sizeof(struct packet_in_queue));
			memcpy(packet->buf, buf, len);
			packet->len = len;
			packet->interface = best_route->interface;
			packet->next_hop_ip = best_route->next_hop;
			queue_enq(queue_of_packets, packet);
			continue;
		}
		memcpy(ether_header->ethr_dhost, next_hop_mac, 6);
		get_interface_mac(best_route->interface, ether_header->ethr_shost);
		send_to_link(len, buf, best_route->interface);
	}
}
