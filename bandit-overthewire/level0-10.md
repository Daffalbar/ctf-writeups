# Level 0
Log into game using SSH with ssh bandit0@bandit.labs.overthewire.org -p 2220 and the password is bandit0

Ive log into the ssh and found file with name readme, so if i want to read file i can just use cat command for read the file.

![alt text](image.png)

Flag = 6y2kwnwK6grgvwvpvLaa2T1cpFEKOhNR

# Level 1
We need to open file with name "-".

Ive try it using cat - but it cant be opened. So ive look into the internet and saw that i need to use ./ before the name of the file. Cause "-" is part of unique symbol that cat cant open just write the name.

![alt text](image-1.png)

Flag = PK8fYLZg2hnHSz83plBL1iEPKdD3QToB

# Level 2
We need to open file with name "--spaces in this filename--"

Cause the filename start with special symbol "-", ive try using ./--spaces in this filename-- but it cant be openend. Then, i noticed that there is space among the name. So for complete this challenge i need to use "\" for the part that has space among it.

![alt text](image-2.png)

Flag =  7ZZ2LFrykP2zEyvBl4m3clcL7tGYJPME

# Level 3
We need to looking for file inside a folder and looking for the hidden file and open it

At the start, i use ls for listing and found folder named "inhere", i use cd command to move inside the folder and try ls for listing. But theres just empty folder, but i think there is hidden file and i use ls and add -la for listing all file contain the hidden file and found file named "...Hiding-From-You" and use cat to open it

![alt text](image-3.png)

Flag = xzTXq1rDJQVVAzdv5cHq1TQytTWufAMq

# Level 4
We need to looking for file that contain the key between all file inside a folder

First of all, i use ls for listing the folder and found folder named "inhere" and i use cd for go inside the folder and use ls again and found 10 file. i try to use du command to looking for the file that heavy i can track the file with password. But all the file are in the same size. So its force me to use cat command one by one to find the key.

![alt text](image-4.png)

Flag = 6C7h9GD8M6ai5nr7wo1RonrzFjj9yIrG

# Level 5
We need to looking for file that contain key between all file and folder

First, i read the hint that the file that contain the key is human-readable, 1033 bytes, and not executable. So i choose to use file command and add aditional . to start search by directory that i place right now -type f that mean regular file and -size 1033c to filter only file with size 1033 byte ! is NOT and -executable for executeable file

![alt text](image-5.png)

Flag = pXa26xhMWaC2SvDotA4r9EgZkulOeSBW