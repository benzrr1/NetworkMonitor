import psutil
import time
from datetime import datetime, timezone
import json


try:
    previous = set()

    print("Running. Press Ctrl+C to stop.")
   
    while True:
        with open("watchlist.json", "r", encoding="utf-8") as file:
             data = json.load(file)

        watchlist = data["ips"]
        connections = psutil.net_connections(kind='inet')
        current = set()




        for connection in connections:
            connection_key = (connection.pid,connection.laddr,connection.raddr,connection.family,connection.type)
            current.add(connection_key)
 
            if connection_key in previous:
                 continue

            utc_now = datetime.now(timezone.utc).isoformat()

            pid = connection.pid
            if pid is not None:
                try:
                    process = psutil.Process(pid)
                    process_name = process.name()
                    print(f"PID: {pid} | Process: {process_name}")
                except psutil.NoSuchProcess: 
                        print(f"Process: not found with PID {pid}")
                except psutil.AccessDenied:
                        print(f"Access denied to process {pid}")
                

            if connection.laddr:

                print(f"local: {connection.laddr.ip}:{connection.laddr.port}")

            else:
            
                print("local: (Not Found)")

            ioc_match = False
            
            if connection.raddr:

                print(f"Remote: {connection.raddr.ip}:{connection.raddr.port}")

                if connection.raddr.ip in watchlist:
                   print("ALERT! IOC Match!")

            else: 
                print("Remote: (Not found)")

            


            print(f"status: {connection.status}")
            

            connections_json = {
             "pid": pid,
             "local": connection.laddr,
             "remote": connection.raddr,
             "status": connection.status,
             "timestamp": utc_now
             }

            with open("data.jsonl", "a", encoding="utf-8") as file:
                 file.write(json.dumps(connections_json, ensure_ascii=False) + "\n")



        previous = current


        time.sleep(1)

                  
        

except KeyboardInterrupt:
        print("\nStopped")
