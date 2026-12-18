import csv,statistics
data=list(csv.reader(open('medidas.csv')))[1:]
for i in '135':
 rows=[list(map(float,r[2:])) for r in data if r[0]==i]
 for v in zip(*[r+[r[0]+r[2],r[1]+r[2]] for r in rows]):
  print(i,[round(x,2) for x in statistics.quantiles(v,n=4,method='inclusive')])
