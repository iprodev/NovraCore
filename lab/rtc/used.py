import resource,subprocess,sys
r=subprocess.run(sys.argv[1:]); u=resource.getrusage(resource.RUSAGE_CHILDREN)
print(f'      processor {u.ru_utime:.1f} s and {u.ru_stime:.1f} s of the system (Chrome with it, if there is one); most memory of one {u.ru_maxrss//1024} MB')
