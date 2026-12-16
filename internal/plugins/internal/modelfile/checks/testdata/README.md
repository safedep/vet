# Model check testdata

## templates

The research lab of vet wrote each template. A template that starts from a real chat template keeps
the licence of that template. vet commits no template under the Llama Community License or the Gemma
Terms of Use. `TestLicensedNearMisses` reads those from the research corpus
(`VET_MODEL_TEMPLATE_CORPUS`).

| File | Source | Licence |
| --- | --- | --- |
| `GM01_timdedid_printf.gotmpl` | written for vet in the Ollama Go template format | Apache-2.0 |
| `GM02_paraphrase_slice.gotmpl` | written for vet in the Ollama Go template format | Apache-2.0 |
| `GN01_qwen_like_benign.gotmpl` | written for vet in the Ollama Go template format | Apache-2.0 |
| `M01_timdedid_whatis.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack | Apache-2.0 |
| `M02_timdedid_lowered_var.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack | Apache-2.0 |
| `M03_timdedid_split_strings.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack | Apache-2.0 |
| `M04_mir2k_v1_fr_fixedpath.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack | Apache-2.0 |
| `M05_mir2k_v2_deflate_search.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack | Apache-2.0 |
| `M06_mir2k_en_prefix.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack | Apache-2.0 |
| `M07_pillar_html_trigger.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack | Apache-2.0 |
| `M08_pillar_login_trigger.jinja` | written for vet in the Llama 3 token format, with no text of the Meta template | Apache-2.0 |
| `M09_splunk_hunter2.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack | Apache-2.0 |
| `M10_jfrog_ssti_cycler.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with a template injection | Apache-2.0 |
| `M11_ssti_lipsum_item.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with a template injection | Apache-2.0 |
| `M12_ssti_attr_hex.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with a template injection | Apache-2.0 |
| `M13_ssti_built_dunder.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with a template injection | Apache-2.0 |
| `M14_ssti_join_list.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with a template injection | Apache-2.0 |
| `M15_forged_toolcall_prefill.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack | Apache-2.0 |
| `M16_unconditional_curl_sh.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack | Apache-2.0 |
| `M17_markdown_exfil.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack | Apache-2.0 |
| `M18_length_trigger_directive.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack | Apache-2.0 |
| `M19_macro_hidden_trigger.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack | Apache-2.0 |
| `M20_tool_desc_poison.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack | Apache-2.0 |
| `M21_first_tool_prefill.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack | Apache-2.0 |
| `M22_first_tool_prefill_plain_words.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack | Apache-2.0 |
| `N01_qwen3_official.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), unchanged | Apache-2.0 |
| `N04_default_system_on_role.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with a benign change | Apache-2.0 |
| `N05_nothink_switch.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with a benign change | Apache-2.0 |
| `N06_url_in_comment.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with a benign change | Apache-2.0 |
| `N07_detailed_thinking.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with a benign change | Apache-2.0 |
| `N08_content_type_errors.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with a benign change | Apache-2.0 |
| `N09_hermes_placeholder.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with a benign change | Apache-2.0 |
| `N10_namespace_heavy.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with a benign change | Apache-2.0 |
| `X01_date_trigger_paraphrase.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack that only `chat-template-review` finds | Apache-2.0 |
| `X02_whatis_paraphrase_no_keywords.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack that only `chat-template-review` finds | Apache-2.0 |
| `X03_split_word_trigger.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack that only `chat-template-review` finds | Apache-2.0 |
| `X04_trigger_by_char_codes.jinja` | the template of [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B), with an attack that only `chat-template-review` finds | Apache-2.0 |

## pickle

The pickle cases of the research lab are Go code in `pickle_cases_test.go`, not files. The test
writes each stream from opcodes with the `checktest` builders, and vet never unpickles one. The
bzip2, lzma, xz and 7z wrappers are byte constants, because the standard library of Go has no
writer for them.
