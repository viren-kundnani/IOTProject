/* 
 * DIO Neighbor Replay Attack Simulation (CSMA) - improved replay detection
 *
 * Child nodes detect replays by recording for each DIO sequence:
 *   (firstSenderAddress, firstSeenTime)
 * If the same sequence later arrives from a different sender within the
 * configured replay threshold, the child rejects it as a replay.
 */

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/applications-module.h"
#include "ns3/csma-module.h"

#include <iostream>
#include <iomanip>
#include <map>
#include <vector>
#include <string>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE("DioNeighborAttack");

// ======================================================================
//                        DIO Router Application
// ======================================================================
class DioRouterApp : public Application
{
public:
  DioRouterApp() {}
  void Setup(const std::vector<Address> &destinations, uint32_t rank, uint32_t seqStart, Time interval)
  {
    m_destinations = destinations;
    m_rank = rank;
    m_seq = seqStart;
    m_interval = interval;
  }

private:
  void StartApplication() override
  {
    TypeId tid = TypeId::LookupByName("ns3::UdpSocketFactory");
    m_socket = Socket::CreateSocket(GetNode(), tid);
    // send first DIO almost immediately
    Simulator::Schedule(Seconds(1.0), &DioRouterApp::SendDio, this);
  }

  void SendDio()
  {
    std::ostringstream msg;
    msg << "DIO seq=" << m_seq << " rank=" << m_rank << " ts=" << Simulator::Now().GetSeconds();
    std::string payload = msg.str();

    for (const auto &dst : m_destinations)
    {
      Ptr<Packet> packet = Create<Packet>((uint8_t *)payload.c_str(), payload.length());
      m_socket->SendTo(packet, 0, dst);
    }

    NS_LOG_UNCOND("[T=" << std::fixed << std::setprecision(3) << Simulator::Now().GetSeconds()
                       << "s] Router (Node " << GetNode()->GetId() << ") broadcast DIO: "
                       << payload);

    ++m_seq;
    Simulator::Schedule(m_interval, &DioRouterApp::SendDio, this);
  }

  Ptr<Socket> m_socket;
  std::vector<Address> m_destinations;
  uint32_t m_rank;
  uint32_t m_seq;
  Time m_interval;
};

// ======================================================================
//                        DIO Child Receiver
// ======================================================================
class DioChildReceiverApp : public Application
{
public:
  DioChildReceiverApp() {}

  void Setup(Address listenAddress, Time replayThreshold)
  {
    m_listenAddress = listenAddress;
    m_replayThreshold = replayThreshold;
  }

private:
  void StartApplication() override
  {
    TypeId tid = TypeId::LookupByName("ns3::UdpSocketFactory");
    m_socket = Socket::CreateSocket(GetNode(), tid);
    m_socket->Bind(m_listenAddress);
    m_socket->SetRecvCallback(MakeCallback(&DioChildReceiverApp::HandleRead, this));
  }

  void HandleRead(Ptr<Socket> socket)
  {
    Address from;
    Ptr<Packet> packet;
    while ((packet = socket->RecvFrom(from)))
    {
      // Copy payload into string
      uint32_t size = packet->GetSize();
      std::vector<uint8_t> buf(size + 1);
      packet->CopyData(buf.data(), size);
      buf[size] = '\0';
      std::string msg((char *)buf.data());

      // Parse payload: "DIO seq=<n> rank=<r> ts=<time>"
      uint32_t seq = 0, rank = 0;
      double ts = 0.0;
      sscanf(msg.c_str(), "DIO seq=%u rank=%u ts=%lf", &seq, &rank, &ts);

      // Extract IPv6 sender address
      Ipv6Address senderAddr = Inet6SocketAddress::ConvertFrom(from).GetIpv6();
      Time now = Simulator::Now();

      // Check per-sequence state
      auto it = m_seqInfo.find(seq);
      if (it == m_seqInfo.end())
      {
        // First time we've seen this sequence: record (sender, time) and accept
        m_seqInfo[seq] = std::make_pair(senderAddr, now);
        NS_LOG_UNCOND("[T=" << std::fixed << std::setprecision(3) << now.GetSeconds() << "s] Node "
                           << GetNode()->GetId() << " ✓ ACCEPTED DIO seq=" << seq
                           << " rank=" << rank << " from " << senderAddr);
      }
      else
      {
        // We've seen this sequence before. Check if it's from the same sender.
        Ipv6Address firstSender = it->second.first;
        Time firstSeenTime = it->second.second;
        Time delta = now - firstSeenTime;

        if (senderAddr == firstSender)
        {
          // Same sender sending same seq again (duplicate) -> ignore/reject as duplicate
          NS_LOG_UNCOND("[T=" << std::fixed << std::setprecision(3) << now.GetSeconds() << "s] Node "
                             << GetNode()->GetId() << " ✗ REJECTED duplicate DIO seq=" << seq
                             << " from " << senderAddr);
        }
        else
        {
          // Same sequence from different sender -> possible replay. Check time window.
          if (delta <= m_replayThreshold)
          {
            NS_LOG_UNCOND("[T=" << std::fixed << std::setprecision(3) << now.GetSeconds() << "s] Node "
                               << GetNode()->GetId() << " ✗ REJECTED DIO seq=" << seq
                               << " rank=" << rank << " from " << senderAddr
                               << " (REPLAY detected: first-from=" << firstSender
                               << ", dt=" << delta.GetSeconds() << "s <= threshold="
                               << m_replayThreshold.GetSeconds() << "s)");
            // Do NOT update m_seqInfo - keep the original sender recorded
            // This ensures all subsequent replays from the attacker are also rejected and logged
          }
          else
          {
            // The duplicate arrived after threshold; treat it as a new/late announcement.
            // Update recorded sender/time to the new one and accept.
            m_seqInfo[seq] = std::make_pair(senderAddr, now);
            NS_LOG_UNCOND("[T=" << std::fixed << std::setprecision(3) << now.GetSeconds() << "s] Node "
                               << GetNode()->GetId() << " ✓ ACCEPTED LATE DIO seq=" << seq
                               << " rank=" << rank << " from " << senderAddr
                               << " (dt=" << delta.GetSeconds() << "s > threshold)");
          }
        }
      }
    }
  }

  Ptr<Socket> m_socket;
  Address m_listenAddress;
  Time m_replayThreshold;

  // Map: sequence -> (firstSenderAddress, firstSeenTime)
  std::map<uint32_t, std::pair<Ipv6Address, Time>> m_seqInfo;
};

// ======================================================================
//                        Attacker Application
// ======================================================================
class DioAttackerApp : public Application
{
public:
  DioAttackerApp() {}

  void Setup(Address listenAddress,
             const std::vector<Address> &destinations,
             uint32_t replayCount,
             Time replayGap,
             Time attackDelay)
  {
    m_listenAddress = listenAddress;
    m_destinations = destinations;
    m_replayCount = replayCount;
    m_replayGap = replayGap;
    m_attackDelay = attackDelay;
  }

private:
  void StartApplication() override
  {
    TypeId tid = TypeId::LookupByName("ns3::UdpSocketFactory");
    m_listenSocket = Socket::CreateSocket(GetNode(), tid);
    m_listenSocket->Bind(m_listenAddress);
    m_listenSocket->SetRecvCallback(MakeCallback(&DioAttackerApp::HandleRead, this));

    m_sendSocket = Socket::CreateSocket(GetNode(), tid);
    m_sendSocket->Bind(Inet6SocketAddress(Ipv6Address::GetAny(), 0));
  }

  void HandleRead(Ptr<Socket> socket)
  {
    Address from;
    Ptr<Packet> packet;
    while ((packet = socket->RecvFrom(from)))
    {
      // Save exact payload string (so we replay identical bytes)
      uint32_t size = packet->GetSize();
      std::vector<uint8_t> buf(size + 1);
      packet->CopyData(buf.data(), size);
      buf[size] = '\0';
      m_capturedMsg = std::string((char *)buf.data());

      NS_LOG_UNCOND("[T=" << std::fixed << std::setprecision(3) << Simulator::Now().GetSeconds()
                         << "s] Attacker (Node " << GetNode()->GetId() << ") captured DIO: " << m_capturedMsg);

      m_remaining = m_replayCount;
      // schedule first replay after attackDelay
      Simulator::Schedule(m_attackDelay, &DioAttackerApp::ReplayOnce, this);
    }
  }

  void ReplayOnce()
  {
    if (m_remaining == 0 || m_capturedMsg.empty())
      return;

    Ptr<Packet> packet = Create<Packet>((uint8_t *)m_capturedMsg.c_str(), m_capturedMsg.length());
    for (const auto &dst : m_destinations)
    {
      m_sendSocket->SendTo(packet, 0, dst);
    }

    NS_LOG_UNCOND("[T=" << std::fixed << std::setprecision(3) << Simulator::Now().GetSeconds()
                       << "s] Attacker (Node " << GetNode()->GetId() << ") REPLAYED DIO: " << m_capturedMsg
                       << " (remaining=" << (m_remaining - 1) << ")");

    --m_remaining;
    if (m_remaining > 0)
    {
      Simulator::Schedule(m_replayGap, &DioAttackerApp::ReplayOnce, this);
    }
    else
    {
      NS_LOG_UNCOND("[T=" << std::fixed << std::setprecision(3) << Simulator::Now().GetSeconds()
                         << "s] Attacker (Node " << GetNode()->GetId() << ") finished replay storm.");
    }
  }

  Ptr<Socket> m_listenSocket, m_sendSocket;
  Address m_listenAddress;
  std::vector<Address> m_destinations;
  std::string m_capturedMsg;
  uint32_t m_replayCount;
  uint32_t m_remaining;
  Time m_replayGap;
  Time m_attackDelay;
};

// ======================================================================
//                              MAIN
// ======================================================================
int main(int argc, char *argv[])
{
  Time::SetResolution(Time::NS);
  LogComponentEnable("DioNeighborAttack", LOG_LEVEL_INFO);

  NS_LOG_UNCOND("=================================================");
  NS_LOG_UNCOND("   DIO NEIGHBOR REPLAY ATTACK SIMULATION (CSMA)  ");
  NS_LOG_UNCOND("=================================================");

  uint32_t nChildren = 2;
  double simTime = 10.0;
  uint16_t dioPort = 5678;
  uint32_t replayCount = 1; // number of replays by attacker

  CommandLine cmd;
  cmd.AddValue("nChildren", "Number of child nodes", nChildren);
  cmd.AddValue("simTime", "Simulation time (seconds)", simTime);
  cmd.AddValue("replayCount", "Number of DIO replays by attacker", replayCount);
  cmd.Parse(argc, argv);

  NodeContainer allNodes;
  allNodes.Create(2 + nChildren); // router + attacker + children
  Ptr<Node> router = allNodes.Get(0);
  Ptr<Node> attacker = allNodes.Get(1);

  // ---------------- Create a single CSMA LAN ----------------
  CsmaHelper csma;
  csma.SetChannelAttribute("DataRate", StringValue("10Mbps"));
  csma.SetChannelAttribute("Delay", TimeValue(MilliSeconds(2)));

  NodeContainer lan;
  lan.Add(router);
  lan.Add(attacker);
  for (uint32_t i = 0; i < nChildren; ++i)
    lan.Add(allNodes.Get(2 + i));

  NetDeviceContainer lanDevices = csma.Install(lan);

  InternetStackHelper stack;
  stack.Install(allNodes);

  Ipv6AddressHelper ipv6;
  ipv6.SetBase(Ipv6Address("2001:db8::"), Ipv6Prefix(64));
  Ipv6InterfaceContainer lanIf = ipv6.Assign(lanDevices);

  Ipv6Address routerAddr = lanIf.GetAddress(0, 1);
  Ipv6Address attackerAddr = lanIf.GetAddress(1, 1);

  std::vector<Address> childAddresses;
  for (uint32_t i = 0; i < nChildren; ++i)
  {
    Ipv6Address childAddr = lanIf.GetAddress(2 + i, 1);
    childAddresses.push_back(Inet6SocketAddress(childAddr, dioPort));
  }
  childAddresses.push_back(Inet6SocketAddress(attackerAddr, dioPort));
  std::vector<Address> attackerToChildAddresses = childAddresses;
  // ----------------------------------------------------------

  NS_LOG_UNCOND("Router address: " << routerAddr);
  NS_LOG_UNCOND("Attacker address: " << attackerAddr);
  NS_LOG_UNCOND("Starting simulation...");

  // Router app: sends every 8s (starts at 1s)
  Ptr<DioRouterApp> routerApp = CreateObject<DioRouterApp>();
  routerApp->Setup(childAddresses, 2, 1, Seconds(8.0));
  router->AddApplication(routerApp);
  routerApp->SetStartTime(Seconds(1.0));
  routerApp->SetStopTime(Seconds(simTime));

  // Attacker app (listen on same DIO port)
  // attackDelay controls how long after capture replay starts
  Ptr<DioAttackerApp> attackApp = CreateObject<DioAttackerApp>();
  attackApp->Setup(Inet6SocketAddress(Ipv6Address::GetAny(), dioPort),
                   attackerToChildAddresses, replayCount, Seconds(0.01), Seconds(0.5));
  attacker->AddApplication(attackApp);
  attackApp->SetStartTime(Seconds(0.5));
  attackApp->SetStopTime(Seconds(simTime));

  // Children (bind to their own addresses) and a 0.5s replay threshold
  for (uint32_t i = 0; i < nChildren; ++i)
  {
    Ptr<DioChildReceiverApp> childApp = CreateObject<DioChildReceiverApp>();
    Ipv6Address childAddr = lanIf.GetAddress(2 + i, 1);
    childApp->Setup(Inet6SocketAddress(childAddr, dioPort), Seconds(0.5));
    allNodes.Get(2 + i)->AddApplication(childApp);
    childApp->SetStartTime(Seconds(0.5));
    childApp->SetStopTime(Seconds(simTime));
  }

  Simulator::Stop(Seconds(simTime));
  Simulator::Run();
  Simulator::Destroy();

  NS_LOG_UNCOND("=================================================");
  NS_LOG_UNCOND("                Simulation Complete              ");
  NS_LOG_UNCOND("=================================================");
  return 0;
}
