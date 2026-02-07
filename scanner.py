import threading,os,sys,ipaddress,struct
from ctypes import *
from socket import *
SIGNATURE='//0XIFNECESSARY//'
class L3(BigEndianStructure):
  _fields_=[
   ('Version',c_ubyte,4),
   ('IHL',c_ubyte,4),
   ('ToS',c_ubyte,8),
   ('Length',c_uint16,16),
   ('Id',c_uint16,16),
   ('Flags',c_uint16,3),
   ('Offset',c_uint16,13),
   ('TTL',c_ubyte,8),
   ('Proto',c_ubyte,8),
   ('Checksum',c_uint16,16),
   ('src',c_uint32,32),
   ('dst',c_uint32,32)
  ]
  def __new__(cls,packet):
    return cls.from_buffer_copy(packet)
  
  def __init__(self,packet):
   self.saddr=inet_ntoa(struct.pack('!I',self.src))
   self.daddr=inet_ntoa(struct.pack('!I',self.dst))
   if self.Proto==1:
     self.protocol='ICMP'
   elif self.Proto==6:
     self.protocol='TCP'
   elif self.Proto==17:
     self.protocol='UDP'

class ICMP(BigEndianStructure):
  _fields_=[
    ('type',c_ubyte),
    ('code',c_ubyte),
    ('checksum',c_ushort)
  ]
  def type_map(self,type):
   if type==3:
     return 'Destination Unreachable'
   elif type==0:
     return 'Echo Reply'
   elif type==8:
     return 'Echo'

  def __init__(self, packet):
    self.icmp_type=self.type_map(self.type)
  def __new__(cls,packet):
    return cls.from_buffer_copy(packet)

class Sniff():
   def __init__(self):
    self.sk=socket(AF_INET,SOCK_RAW,IPPROTO_ICMP)
    self.sk.setsockopt(IPPROTO_IP,IP_HDRINCL,1)
    self.sk.bind(('0.0.0.0',0))
   def sniff(self,checked,lock,event):
        while not event.is_set(): 
            try:
             packet=self.sk.recv(1500)
            except KeyboardInterrupt:
              self.sk.close()
              exit(0) 
            ip=L3(packet)
            if ip.protocol=='ICMP':
                icmp=ICMP(packet[ip.IHL*4:(ip.IHL*4)+8])
                with lock:
                    if icmp.code==3 and ip.saddr not in checked:
                     print(f"{ip.saddr} is UP")
                     checked.add(ip.saddr)

def scan(subnet,checked,lock,event):
   sk=socket(AF_INET,SOCK_DGRAM)
   ports=[53,67,68,69,123,137,138,161,162]
   for ip in ipaddress.IPv4Network(subnet).hosts():
    for port in ports: 
     with lock:     
      if ip.exploded not in checked:
        sk.sendto(SIGNATURE.encode(),(ip.exploded,port))
      else:
       break 
   sk.close()
   event.set()
   print("Scan ended. press CTRL + C to exit.")
      
    
if __name__=='__main__':
    sub=sys.argv[1]
    checked=set()
    sniffer=Sniff()
    lock=threading.Lock()
    event=threading.Event()
    threading.Thread(target=scan,args=(sub,checked,lock,event)).start()
    sniffer.sniff(checked,lock,event)
  
    
