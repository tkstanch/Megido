import json,random,torch,time,pathlib
torch.set_num_threads(4); random.seed(7)
from transformers import AutoModelForCausalLM,AutoTokenizer
from peft import LoraConfig,get_peft_model,PeftModel
M='Qwen/Qwen2.5-Coder-0.5B-Instruct'; OUT=pathlib.Path('ai_engine/training/adapter')
tok=AutoTokenizer.from_pretrained(M)
texts=[]
for l in open('ai_engine/training/dataset.jsonl'):
    r=json.loads(l)
    if 'messages' in r: texts.append(tok.apply_chat_template(r['messages'],tokenize=False))
    else: texts.append(r.get('text',''))
sft=texts*3
corpus=[json.loads(l)['text'] for l in open('ai_engine/training/corpus_all.jsonl')]
random.shuffle(corpus); data=sft+corpus[:500]; random.shuffle(data)
print(len(sft),'sft',len(data),'total',flush=True)
model=AutoModelForCausalLM.from_pretrained(M,torch_dtype=torch.float32)
if (OUT/'adapter_config.json').exists():
    model=PeftModel.from_pretrained(model,str(OUT),is_trainable=True); print('resumed adapter')
else:
    model=get_peft_model(model,LoraConfig(r=32,lora_alpha=64,target_modules=['q_proj','k_proj','v_proj','o_proj'],task_type='CAUSAL_LM'))
model.train(); model.config.use_cache=False
opt=torch.optim.AdamW([p for p in model.parameters() if p.requires_grad],lr=1e-4)
for i,t in enumerate(data):
    x=tok(t[:4000],return_tensors='pt',truncation=True,max_length=320)
    if x.input_ids.shape[1]<20: continue
    out=model(**x,labels=x.input_ids); out.loss.backward()
    torch.nn.utils.clip_grad_norm_(model.parameters(),1.0); opt.step(); opt.zero_grad()
    if i%10==0: print(i,'/',len(data),'loss',round(float(out.loss.detach()),3),time.strftime('%H:%M:%S'),flush=True)
    if i%50==49: model.save_pretrained(str(OUT)); print('saved',i,flush=True)
model.save_pretrained(str(OUT)); tok.save_pretrained(str(OUT)); print('DONE')
